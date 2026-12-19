"""探测目标清单：全部从既有配置与既有表**推导**，不提供手工录入。

为什么不做一个"目标管理"页面（这是本模块最需要解释的一条决定）：
链路看板的价值在于它反映的是"平台实际依赖什么"，而不是"某人某天记得填了什么"。
手工清单一定会腐烂——加了新应用没人补录，于是看板永远看不到它；下线了没人删，
于是永远显示离线。而这里每一路目标的来源，本来就是平台运行所必需的配置或已经
入库的事实：数据库地址在 DATABASES 里、Redis 在 CELERY_BROKER_URL 里、
Nginx/Jenkins/supervisor 在 OPS_DISCOVERY_CONFIG 里、纳管主机在 FirewallHost 里、
服务端口在 ServiceRegistry 里。配置改了目标自动跟着改，这才是"看板"两个字的意思。
代价是"想探一个新东西"必须先让它进入上述任一处——这个代价我们认为值得付。

三条纪律：
  1. **node_key 必须可推导且稳定。** 跨轮对齐、"连续离线 N 轮"全靠它，
     所以只用 IP/端口/应用统一名拼，绝不使用自增 id（同一台主机重建行会变 id，
     历史曲线会断成两个节点）。
  2. **占位符地址不是离线，是不存在。** 仓库里 settings 的出厂值是 `x.x.20.226`、
     `10.2.xx.xxx` 这种占位串。若把它们当目标去探，结果是**永远离线**——
     一条永不停歇的假告警会把真告警淹掉。所以非法地址一律剔除并写明原因，
     页面上根本不出现这个节点。
  3. **超出上限的目标显式为 unknown。** 截断永远不能伪装成"探测通过"。
     被截掉的目标照样进 ProbeResult，state=unknown、reason=not_probed_over_cap。

排序是确定性的（优先级 + node_key 字典序），所以两轮之间"哪些目标被截掉了"
不会来回跳，看图的人不会被换位的节点误导。
"""
import ipaddress
import re
from urllib.parse import urlparse

from django.conf import settings

# 目标来源的展示优先级：控制机永远第一（它不通，后面所有结论都不作数）。
PRIORITY = {
    'ctrl': 0,      # Ansible 控制机 SSH
    'infra': 1,     # 数据库 / Redis
    'edge': 2,      # Nginx 反向代理（门户入口）
    'build': 3,     # Jenkins
    'svc': 4,       # supervisor 面板 + 已确认的业务服务
    'host': 5,      # 纳管主机（WinRM / SSH）
}


_KEY_BAD = re.compile(r'[|\s\x00-\x1f$\'"\\`]')


def _safe_key(key):
    """node_key 进得了 shell、也进得了解析：'|' 是字段分隔符，引号/反斜杠是 shell 噪声。

    业务服务的 node_key 里含 ServiceRegistry.canonical_name，那是**人工登记**的字段，
    不能假设它干净。脚本侧用带引号的 heredoc（不做变量展开）+ 全程 "$1" 形式取值，
    这里再把这些字符清掉，两道一起保证"名字里带个引号"最坏也只是节点名变丑，
    不会变成命令的一部分。
    `$` 也在剔除之列，尽管带引号的 heredoc 下它本来就是惰性的：留着一个能展开的字符，
    等于等着哪天有人把 heredoc 的引号去掉（改成 `<<TGT` 会开始做变量展开）就变成注入。
    长度按模型字段上限 128 截。
    """
    return _KEY_BAD.sub('', str(key))[:128]


def valid_ip(value):
    """是合法 IP 才返回规范化字符串；主机名、占位符、空值一律返回 ''。

    这里刻意不解析主机名：解析要靠内网 DNS，把"看板上一个节点"交给 DNS 的
    可用性是多余的耦合，而且解析结果会变，node_key 就不稳定了。
    """
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except (ValueError, TypeError):
        return ''


def _t(node_key, ip, port, label, group, category):
    return {'node_key': _safe_key(node_key), 'ip': ip, 'port': int(port), 'label': label,
            'group': group, 'category': category, 'prio': PRIORITY[group]}


def _from_infra():
    out, notes = [], []
    db = (getattr(settings, 'DATABASES', {}) or {}).get('default', {})
    ip = valid_ip(db.get('HOST'))
    port = str(db.get('PORT') or '3306').strip()
    if ip and port.isdigit():
        out.append(_t('infra:mysql:%s:%s' % (ip, port), ip, port,
                      '业务数据库 MySQL', 'infra', 'infra'))
    else:
        notes.append('数据库地址无法作为探测目标（HOST=%r 不是 IP 或端口非数字），'
                     '该节点不显示。' % db.get('HOST'))
    broker = urlparse(str(getattr(settings, 'CELERY_BROKER_URL', '') or ''))
    if broker.hostname and broker.port:
        # 只有合法 IP 才进清单：redis 主机名写错的情况同样是占位符没替换
        bip = valid_ip(broker.hostname)
        if bip:
            out.append(_t('infra:redis:%s:%d' % (bip, broker.port), bip, broker.port,
                          '任务队列 Redis', 'infra', 'infra'))
        else:
            notes.append('Redis 地址 %s 不是 IP，跳过（探活只做 TCP 连通，不做 DNS）。'
                         % broker.hostname)
    return out, notes


def _from_control():
    """控制机本身。它不通时本轮所有结果都必须降级，见 probe.run_round。"""
    host = valid_ip((getattr(settings, 'ANSIBLE_CONFIG', {}) or {}).get('HOST'))
    if not host:
        return [], ['Ansible 控制机地址不是 IP（占位符未替换或写成了主机名），'
                    '本轮无法探测，链路状态将显示为无法判定。']
    return ([_t('ctrl:ansible:%s:22' % host, host, 22, 'Ansible 控制机 SSH', 'ctrl', 'infra')],
            [])


def _from_ops_services():
    out, notes = [], []
    cfg = getattr(settings, 'OPS_DISCOVERY_CONFIG', {}) or {}
    ng = valid_ip(cfg.get('NGINX_HOST'))
    if ng:
        out.append(_t('edge:nginx:%s:80' % ng, ng, 80, 'Nginx 反向代理（门户入口）',
                      'edge', 'infra'))
    else:
        notes.append('Nginx 地址 NGINX_HOST=%r 不是 IP，反向代理节点不显示。'
                     % cfg.get('NGINX_HOST'))
    jh = valid_ip(cfg.get('JENKINS_HOST'))
    if jh:
        out.append(_t('build:jenkins:%s:8080' % jh, jh, 8080, 'Jenkins', 'build', 'infra'))
    # supervisor 面板端口是每台应用机本机端口，未配置 IP 时按配置项语义跳过
    sp = cfg.get('SUPERVISOR_WEB_PORT')
    for ip in (cfg.get('SUPERVISOR_HOSTS') or []):
        sip = valid_ip(ip)
        if sip and sp:
            out.append(_t('svc:supervisor:%s:%s' % (sip, sp), sip, sp,
                          'supervisor 面板', 'svc', 'service'))
    return out, notes


def _from_registry():
    """已确认的服务登记：一条 (应用名, 部署IP, 端口) 一个节点。

    只取 confirmed——candidate 是自动发现的猜测，把猜测画成节点会让"离线"变成
    "某个猜出来的东西没连上"，那种告警没人会处理。待确认条目在拓扑里以
    "候选"形态呈现（见 services/topology.py），不参与探活。
    """
    out, notes = [], []
    try:
        from opsanalysis.models import ServiceRegistry
        rows = list(ServiceRegistry.objects.filter(status='confirmed')
                    .order_by('canonical_name').values('canonical_name', 'server_ips', 'port'))
    except Exception:
        return [], ['服务登记表不可用，本轮不探测业务服务。']
    for row in rows:
        name = (row['canonical_name'] or '').strip()
        port = row['port']
        if not name or not port:
            continue
        for ip in (row['server_ips'] or []):
            sip = valid_ip(ip)
            if not sip:
                continue
            key = 'svc:%s:%s:%s' % (name.replace(' ', ''), sip, port)
            out.append(_t(key, sip, port, '%s:%s' % (name, port), 'svc', 'service'))
    if not out:
        notes.append('服务登记里没有"已确认且带端口"的条目，业务服务节点为空：'
                     '需要看服务存活请先把自动发现的候选确认掉。')
    return out, notes


def _from_hosts():
    """纳管主机：探的是"平台还管不管得着它"，不是"它开没开机"。

    Windows 组探 WinRM 5985、其它组探 SSH 22——这正是采集与下发实际使用的端口，
    所以这个节点离线就意味着"下一轮采集必然失败"，是有 actionable 意义的信号；
    探 ICMP 反而只会得到一个"活着但采不到"的误导结论。
    """
    out, notes = [], []
    try:
        from firewall.models import FirewallHost
        rows = list(FirewallHost.objects.filter(enabled=True)
                    .order_by('ip').values_list('ip', 'hostname', 'ansible_group'))
    except Exception:
        return [], ['主机表不可用，本轮不探测纳管主机。']
    for ip, hostname, group in rows:
        sip = valid_ip(ip)
        if not sip:
            continue
        win = 'windows' in (group or '').lower()
        port = 5985 if win else 22
        what = 'WinRM' if win else 'SSH'
        out.append(_t('host:%s:%s' % (sip, port), sip, port,
                      '%s（%s）' % (hostname or ip, what), 'host', 'host'))
    if not out:
        notes.append('没有纳入管理的主机（FirewallHost.enabled 全为假），主机层无节点。')
    return out, notes


def build_targets():
    """返回 (要探测的目标, 超上限未探测的目标, 口径说明)。

    前两组按 (优先级, node_key) 确定性排序，切点在 MAX_TARGETS 上。
    截断信息进 notes（会显示在看板顶部的口径说明里），不静默丢目标。
    """
    lb = getattr(settings, 'LINKBOARD_CONFIG', {}) or {}
    limit = int(lb.get('MAX_TARGETS', 256))
    targets, notes = [], []
    for fn in (_from_control, _from_infra, _from_ops_services, _from_registry, _from_hosts):
        part, part_notes = fn()
        targets += part
        notes += part_notes
    # node_key 去重：同一 ip:port 可能既来自登记又来自纳管清单，留优先级高的那个
    seen, uniq = {}, []
    for t in sorted(targets, key=lambda x: (x['prio'], x['node_key'])):
        if t['node_key'] in seen:
            continue
        seen[t['node_key']] = True
        uniq.append(t)
    dropped = len(uniq) - limit
    if dropped > 0:
        notes.append('目标总数 %d 超过每轮上限 %d（LINKBOARD_CONFIG.MAX_TARGETS），'
                     '本轮只探前 %d 个，其余 %d 个记为"无法判定"。'
                     % (len(uniq), limit, limit, dropped))
        for t in uniq[limit:]:
            t['probed'] = False
    return uniq[:limit], uniq[limit:], notes
