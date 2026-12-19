"""报表/PDF 出机器前的唯一一道闸。三层，任何一层不放行就不许出文件。

为什么报表需要一道单独的闸（而不是沿用 sysmanage.services.redact 就够了）：
`redact_text` 是给**执行留痕**用的，它的取舍是"宁可少打码也要保住可追溯性"——
命令输出里 40 字符以上的字母数字串无处不在（SHA256、任务 ID、base64 PowerShell），
一刀切会把 12000 字符的 ansible 输出抹成 3 个字符。报表的取舍正相反：
**报表是平台唯一把数据搬出机器的通道**，读者是领导、载体是 PDF/U盘/截图，
一份中文报表里没有任何一条正当理由出现长串令牌。所以这里用更狠的模式集，
并且失败即拒绝出件，而不是打个码就放行。

三层：
  L1 形状闸（在 agg.item()/agg.block() 里）：numbers 与 KPI value 只收数字或 None，
     数据库里的自由文本（result / output / stdout / 命令行 / 路径）从结构上就进不来。
  L2 模式闸（本文件 mask）：对剩下的**所有**字符串过一遍凭据/令牌/绝对路径模式，
     命中即打码并计数。字符串能出现在报表里只有两种来源：我们自己写的模板文案，
     以及 TOP 榜的标签（威胁名、主机名）与管理员手填的报表标题/备注——
     后两者都是库里的文本，必须过闸。打码计数会显示在页面上，不静默。
  L3 已知值闸 + 断言（本文件 assert_no_secrets）：把配置里登记的凭据**明文值**
     逐个拿来比对（ANSIBLE_CONFIG.PASSWORD、OPS_LLM_CONFIG.API_KEY、SECRET_KEY、
     数据库口令……），以及 VMP_RPT_BAN_WORDS 列出的禁区字面量。
     只要出现——无论以什么形态、是否被 key=value 包裹——直接抛错拒绝出件。
     这一层不看模式，因为最危险的泄露恰恰是"一句不带等号的大白话里夹了口令"。

已知值闸刻意**只报掩码摘要、不回显原文**：违规样本本身可能就是那个口令，
把它写进异常信息等于又泄露一次（而且异常还会进日志、进页面）。
"""
import os
import re

from django.conf import settings

from sysmanage.services.redact import redact_text

# 与 opsanalysis/services/llm.py 的提示词脱敏同源，再加报表专用的狠模式。
# 名字会进报表元数据（redaction.masked），所以必须是人能看懂的词。
EXTRA_PATTERNS = (
    # 无锚点的长十六进制/令牌串：会话 cookie 值、SHA 摘要都长这样。
    # 报表里出现它只能是泄露；执行留痕里出现它是常态，故只在这一层拦。
    ('token_blob', re.compile(r'(?<![A-Za-z0-9])[A-Fa-f0-9]{32,}(?![A-Za-z0-9])')),
    # 绝对路径：暴露内网目录结构，且口令常藏在路径里
    ('abs_path', re.compile(r'(?i)(?:[A-Za-z]:\\|/(?:etc|opt|var|usr|home|root)/)\S*')),
    ('private_key', re.compile(r'(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----')),
    # URL query 里的凭据：?name=root&pass=Admin123 这种拼法在本仓库真实存在
    # （domain/services/nginx_service.py:66），key 名不带 password 字样时也拦得住。
    ('url_credential', re.compile(
        r'(?i)[?&][A-Za-z0-9_]*(?:pass|pwd|token|secret|key|session|sid)[A-Za-z0-9_]*=[^&\s]+')),
    # 连接串：jdbc:mysql://…user…password…
    ('conn_string', re.compile(r'(?i)\b(jdbc:|odbc:|mysql://|mssql://|postgres(ql)?://)\S+')),
)

LABEL_MAX = 120


class ReportLeakError(RuntimeError):
    """报表内容未通过出件闸。视图据此拒绝生成 PDF，只回中文摘要。"""


def ban_words():
    """环境变量 VMP_RPT_BAN_WORDS（逗号分隔）里的字面量，出现即拒绝出件。

    存在的理由：仓库里还有硬编码口令（domain/services/nginx_service.py:66 的
    `?name=root&pass=Admin123`、以及写死的 SOLONID 会话值）。它们不是配置项，
    L3 的"已知值 harvest"从 settings 里取不到。与其把口令明文抄进一个新文件
    （那本身又是一次扩散），不如让内网管理员在部署时把已知口令列为禁区——
    不改代码、不留副本，但照样硬拦。
    """
    raw = os.environ.get('VMP_RPT_BAN_WORDS', '')
    return [w.strip() for w in raw.replace('\n', ',').split(',') if w.strip()]


# --------------------------------------------------------------------------- L3 素材
def harvest_secrets():
    """从配置层取出"绝不能出现在报表里的明文值"，返回 [(来源路径, 值)]。

    取两处：sysmanage 可编辑白名单里标了 is_secret 的项（这是平台唯一的凭据登记表），
    加上 settings 里名字像凭据的扁平键与数据库口令（这些不在白名单内，
    正因为不在，才更没人会想到去脱敏它）。
    """
    out = []
    try:
        from sysmanage.services import config as sysconfig
        for path, _group, _vtype, is_secret, _desc, _dft in sysconfig.EDITABLE:
            if not is_secret:
                continue
            v = sysconfig.effective(path)
            if isinstance(v, str) and len(v) >= 4:
                out.append((path, v))
    except Exception:
        # 取不到白名单不影响出件安全：下面仍会按 settings 名字模式扫一遍
        pass
    for name in dir(settings):
        if name.startswith('_'):
            continue
        if not re.search(r'(?i)SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|SALT', name):
            continue
        v = getattr(settings, name, None)
        if isinstance(v, str) and len(v) >= 4:
            out.append((name, v))
    for alias, db in (getattr(settings, 'DATABASES', {}) or {}).items():
        pw = db.get('PASSWORD')
        if isinstance(pw, str) and len(pw) >= 4:
            out.append(('DATABASES.%s.PASSWORD' % alias, pw))
        opts = db.get('OPTIONS') or {}
        if isinstance(opts, dict):
            for k, v in opts.items():
                if re.search(r'(?i)pass|secret|token', k) and isinstance(v, str) and len(v) >= 4:
                    out.append(('DATABASES.%s.OPTIONS.%s' % (alias, k), v))
    return out


# --------------------------------------------------------------------------- 遍历
def flatten(payload, path=''):
    """深度遍历，产出 (路径, 字符串)。路径用于报错时指出问题出在哪个键。"""
    if isinstance(payload, dict):
        for k, v in payload.items():
            child = '%s.%s' % (path, k) if path else str(k)
            if isinstance(v, str):
                yield child, v
            else:
                yield from flatten(v, child)
    elif isinstance(payload, (list, tuple)):
        for i, v in enumerate(payload):
            child = '%s[%d]' % (path, i)
            if isinstance(v, str):
                yield child, v
            else:
                yield from flatten(v, child)
    elif isinstance(payload, str):
        yield path, payload


def mask_one(text):
    """打码一段文本，返回 (打码后文本, 命中的模式名列表)。"""
    hits = []
    s = redact_text(text, long_b64=True)
    if s != text:
        hits.append('shared_credential')
    for name, rx in EXTRA_PATTERNS:
        new = rx.sub('***', s)
        if new != s:
            hits.append(name)
            s = new
    return s, hits


def _clip(s, secrets=(), words=()):
    """报错用的摘要：模式打码 + 已知值剔除 + 截断，绝不把原文递进异常/日志。

    已知值这一步不能省：违规样本**本身就是那个口令**（比如"控制机口令是 xxx"
    这种不带 key= 的大白话，模式闸认不出来，只能靠 L3 的已知值比对命中）。
    把它原样写进异常信息等于又泄露一次——异常会进日志、进页面、进运维的截图。
    """
    out = mask_one(s)[0]
    for _src, val in secrets:
        if val:
            out = out.replace(val, '***')
    for w in words:
        if w:
            out = out.replace(w, '***')
    return out[:48]


# --------------------------------------------------------------------------- 检查
_RESIDUAL = (re.compile(r'(?i)\b(password|passwd|pwd|passphrase|pass|secret|api[_-]?key|'
                        r'authorization|cookie|token|solonid|jsessionid|session[_-]?id)\b'
                        r'\s*[=:]\s*(?!\*\*\*)\S'),
             re.compile(r'(?i)[?&][A-Za-z0-9_]*(?:pass|pwd|token|secret|key|sid)[^=&]*='
                        r'(?!\*\*\*)[^&\s]+'))


def rx_hit(text):
    """打码之后**仍然**像凭据：说明混进来的是这套模式没覆盖的形态。"""
    return any(rx.search(text) for rx in _RESIDUAL)


def scan(payload, secrets=None, words=None, strict=True):
    """只检查、不修改 payload。返回违规列表 [{path, kind, sample}]。

    strict=True（用于 assert_no_secrets）：只要**有任何凭据形态**就算违规。
      这是给我们自己写的那部分文案用的硬闸——gap/建议/评分依据里出现
      `password=` 只可能是编码失误（把库里的原始字段插进了模板），必须炸。
    strict=False（用于 guard 的最后一步）：只拦三类真出事的情况——
      已知凭据明文出现在报表里、命中管理员设定的禁区字面量、打码后仍残留凭据形态。
      库里的自由文本（Defender 威胁名之类）长得像令牌是常态，
      为它拒绝出整份月报会把运维逼成"关掉脱敏开关"，那才是真正的风险。
      这些命中会被打码并计入 redaction.masked，页面与 PDF 显式回报，不静默。
    """
    secrets = harvest_secrets() if secrets is None else secrets
    words = ban_words() if words is None else words
    bad = []
    for path, text in flatten(payload):
        for src, val in secrets:
            if val and val in text:
                bad.append({'path': path, 'kind': 'known_secret:%s' % src,
                            'sample': _clip(text, secrets, words)})
        for w in words:
            if w and w in text:
                bad.append({'path': path, 'kind': 'ban_word',
                            'sample': _clip(text, secrets, words)})
        masked, hits = mask_one(text)
        if strict:
            for h in hits:
                bad.append({'path': path, 'kind': 'pattern:%s' % h,
                            'sample': _clip(text, secrets, words)})
        elif rx_hit(masked):
            bad.append({'path': path, 'kind': 'residual_pattern',
                        'sample': _clip(text, secrets, words)})
    return bad


def assert_no_secrets(payload):
    """硬断言：这份 payload 里不许有任何凭据形态的内容。未通过即抛 ReportLeakError。"""
    bad = scan(payload, strict=True)
    if bad:
        raise ReportLeakError(
            '报表内容含疑似凭据，已拒绝出件（%d 处）：%s'
            % (len(bad), '; '.join('%s→%s' % (b['kind'], b['sample']) for b in bad[:5])))
    return payload


def mask_to_stable(text, limit=3):
    """反复打码直到不再变化（最多 limit 轮）。

    必须打到不动点：guard 的最后一步是 strict 断言，它等于"再打一次码，
    只要还能改动就说明没打干净"。若某条模式的替换结果恰好落进另一条模式的
    匹配范围（真实存在：路径里的 ?pass=x 先被 abs_path 抹成 ***，
    剩下的引号配对变化会牵出下一条命中），只过一轮就会让断言在**已经安全**的
    报表上炸掉——那种失败运维看不懂，最后的处置是"把闸关掉"，那才是事故。
    """
    names = set()
    s = text
    for _ in range(limit):
        s2, hits = mask_one(s)
        names.update(hits)
        if s2 == s:
            break
        s = s2
    return s, names


# --------------------------------------------------------------------------- 出件闸
def guard(payload):
    """跑完三层，原地打码所有字符串，写 redacted/redaction 元数据，然后做 L3 断言。

    返回同一个 payload。PDF 只接受 `payload['redacted'] is True`（见 pdf.py），
    这样"忘了过闸"不会退化成"少打一个码"，而是直接出不了件。
    """
    masked = {}
    # 先取全部"字符串所在的容器与键"再原地替换：遍历生成器的同时改结构会漏项
    for container, key, _path in _string_slots(payload):
        new, names = mask_to_stable(container[key])
        for h in names:
            masked[h] = masked.get(h, 0) + 1
        if new != container[key]:
            container[key] = new
    truncated = clip_labels(payload)
    payload['redaction'] = {
        'checked_strings': sum(1 for _ in flatten(payload)),
        'masked': masked,
        'masked_total': int(sum(masked.values())),
        'labels_truncated': truncated,
        'known_secrets_compared': len(harvest_secrets()),
        'ban_words': len(ban_words()),
        'layers': ('shape', 'pattern', 'known_value'),
    }
    payload['redacted'] = True
    assert_no_secrets(payload)
    return payload


def clip_labels(payload, limit=LABEL_MAX):
    """TOP 榜标签限长：自由文本字段可能塞进一整段命令行，报表不该有那么宽的单元格。"""
    n = 0
    for block in payload.get('blocks', []):
        for lst in (block.get('top') or {}).values():
            for row in lst:
                if isinstance(row, list) and row and isinstance(row[0], str):
                    if len(row[0]) > limit:
                        row[0] = row[0][:limit] + '…'
                        n += 1
    return n


def _string_slots(payload, path=''):
    """收集所有"字符串所在的容器与键"，以便原地替换（生成器遍历不能直接改结构）。"""
    slots = []
    stack = [(payload, path)]
    while stack:
        obj, p = stack.pop()
        if isinstance(obj, dict):
            for k, v in obj.items():
                child = '%s.%s' % (p, k) if p else str(k)
                if isinstance(v, str):
                    slots.append((obj, k, child))
                elif isinstance(v, (dict, list, tuple)):
                    stack.append((v, child))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                child = '%s[%d]' % (p, i)
                if isinstance(v, str):
                    slots.append((obj, i, child))
                elif isinstance(v, (dict, list, tuple)):
                    stack.append((v, child))
    return slots


def assert_ready(payload):
    """出件前的最后一句：没过闸的 payload 一律拒绝。"""
    if not isinstance(payload, dict) or payload.get('redacted') is not True:
        raise ReportLeakError('该报表数据未经过脱敏闸（redacted 不为真），拒绝出件。')
    return payload
