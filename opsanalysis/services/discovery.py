"""运维分析——服务关联自动发现（只读）。

三处只读发现源，以 ip:port 为连接键聚合成"逻辑应用"，写入 ServiceRegistry 候选：
  1) Nginx：upstream <域名> { server ip:port } + server{ server_name / access_log / proxy_pass }
  2) Jenkins：jobs/*/config.xml → job 名 / git 项目 / 部署 IP / command 里的 supervisor 程序与端口
  3) Supervisor：各应用机 [program:x] / command(端口) / stdout_logfile（Linux 走 discover_supervisor.py，
     Windows 复用 ops_impact_windows.yml 采集到的 supervisor 段）

红线：全程只读，绝不 reload nginx / 触发构建 / start-stop-restart supervisor。
发现结果只产出 candidate（待确认）与合并别名，绝不覆盖人工已 confirmed 的记录内容。
"""
import logging
import re
import posixpath
from datetime import datetime

from django.conf import settings

from firewall.services.ansible_executor import parse_host_json

from opsanalysis.services.collectors import (
    collect_impact_windows, detect_os_type,
)
from opsanalysis.services.sync import ops_run_playbook, host_alive

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------ 采集

def _cfg():
    return getattr(settings, 'OPS_DISCOVERY_CONFIG', {}) or {}


def _run(playbook, target_host, extra=None, initiated_by='system', timeout=120):
    """下发只读发现 playbook，返回 parse_host_json 的 data（失败 None）。"""
    ev = {'target_host': target_host}
    if extra:
        ev.update(extra)
    res = ops_run_playbook(playbook, ev, timeout=timeout, initiated_by=initiated_by,
                           name=playbook.replace('.yml', ''))
    if not res.get('ok'):
        logger.warning('discovery %s@%s 执行失败: %s', playbook, target_host,
                       (res.get('error') or 'unknown'))
        return None
    data = parse_host_json(res.get('stdout', ''), target_host)
    if data is None:
        logger.warning('discovery %s@%s 输出解析失败', playbook, target_host)
    return data


def collect_nginx(initiated_by='system'):
    host = _cfg().get('NGINX_HOST')
    if not host:
        return None
    return _run('ops_discover_nginx.yml', host,
                extra={'nginx_conf': _cfg().get('NGINX_CONF') or ''},
                initiated_by=initiated_by)


def collect_jenkins(initiated_by='system'):
    host = _cfg().get('JENKINS_HOST')
    if not host:
        return None
    return _run('ops_discover_jenkins.yml', host,
                extra={'jenkins_jobs_dir': _cfg().get('JENKINS_JOBS_DIR') or ''},
                initiated_by=initiated_by)


def collect_supervisor(ip, initiated_by='system'):
    """采集单台应用机的 supervisor 程序；按 OS 路由。返回 [program dict] 或 []。"""
    ost = detect_os_type(ip)
    if ost == 'windows':
        # 复用影响采集里的 supervisor 段，避免为 Windows 再写一份发现脚本
        r = collect_impact_windows(ip, initiated_by=initiated_by)
        if not r.get('ok'):
            return []
        sup = (r.get('data') or {}).get('supervisor') or {}
        progs = []
        for p in (sup.get('ini_programs') or []):
            progs.append({'name': p.get('name'), 'port': p.get('port'),
                          'command': p.get('command', ''),
                          'stdout_logfile': p.get('stdout_logfile', ''),
                          'ini_file': p.get('ini_file', ''), 'status': ''})
        return progs
    data = _run('ops_discover_supervisor.yml', ip, initiated_by=initiated_by)
    if not data:
        return []
    return data.get('programs') or []


# ------------------------------------------------------------------ 关联

class _App(object):
    """一个逻辑应用的聚合中间态（用 set 去重，最后落库）。"""

    def __init__(self, identity):
        self.identity = identity
        self.names = set()          # 各系统里出现过的名字（域名/job/program/upstream）
        self.domains = set()
        self.server_ips = set()
        self.ports = set()
        self.supervisor_program = ''
        self.supervisor_group = ''
        self.supervisor_group_members = set()
        self.jenkins_job = ''
        # 前后端分离项目有两个 job（后端部署应用机、前端部署 nginx 机），
        # jenkins_job 只存第一个（向后兼容），完整清单用 add_jenkins_job 累积：
        self.jenkins_jobs = []
        self.git_project = ''
        self.git_name = ''
        self.app_log_path = ''
        self.nginx_access_log = ''
        self.nginx_error_log = ''
        self.nginx_roots = set()
        # Nginx server 块内每条 location 的 proxy_pass 证据（site → endpoint）。
        # 不把同一 server 的多个目标当作同一个项目的身份；后续只在此证据上
        # 选唯一主后端，其他目标仅展示为关联。
        self.nginx_route_links = []
        # Nginx 明确反代到的 (host, port) 与 Supervisor 程序的匹配结果。分组桥接
        # 只认 match='host_port' 的锚点，不能用“本机只有一个程序”的兜底来放行。
        self.proxy_anchors = []
        # 结构化证据由发现引擎生成；confidence 仍保留人类可读的摘要。
        self.association_evidence = []
        self.evidence = []          # 匹配依据（写进 confidence）
        # 仅用于"合并同一应用的多条候选"的连接键（如 ip:port），不落库：
        self.extra_keys = set()
        # 合并后被本条吸收掉的其它候选 identity（清理陈旧拆分记录用）：
        self.absorbed = set()

    def add_jenkins_job(self, name):
        """登记一个 jenkins job（保序去重）；第一个同时写入单值字段向后兼容。"""
        name = (name or '').strip()
        if not name:
            return
        if name not in self.jenkins_jobs:
            self.jenkins_jobs.append(name)
        if not self.jenkins_job:
            self.jenkins_job = name

    def add_ip(self, ip):
        if ip:
            self.server_ips.add(ip)

    def add_port(self, p):
        if p:
            try:
                self.ports.add(int(p))
            except (ValueError, TypeError):
                pass

    def add_ipport(self, ip, p):
        """登记一个 ip:port 连接键（不参与落库的 port 选择，只用于跨源合并）。"""
        if ip and p:
            try:
                self.extra_keys.add('ipport:%s:%d' % (ip, int(p)))
            except (ValueError, TypeError):
                pass


def _index_supervisor(sup_by_ip):
    """返回两个索引：{(ip, port): program} 精确匹配，{ip: [program]} 按主机兜底。"""
    by_ipport = {}
    by_ip = {}
    for ip, progs in sup_by_ip.items():
        for p in progs:
            by_ip.setdefault(ip, []).append(p)
            port = p.get('port')
            if port:
                by_ipport[(ip, int(port))] = p
    return by_ipport, by_ip


def _match_prog_on_host(cands, port, name_hints=()):
    """nginx upstream 成员 ip:port 没能按 (ip,port) 精确命中 supervisor 程序时的兜底匹配。

    Windows 应用的 command 里端口常写成 --port 8878 / -p 8878，采集端正则未提取到
    port 字段，导致 (ip,port) 索引里没有它——于是 nginx 侧只拿到 IP、拿不到程序名，
    supervisor 侧又独立成一条候选，一个服务被拆成两条(分别缺 nginx/jenkins 与 program)。
    这里按主机内的程序做无歧义兜底：
      1) 端口作为独立数字出现在某程序 command 里 → 命中它；
      2) 程序名核心词元与 upstream/域名首标签相同、或互为前缀(如 h5858.4307.com ↔
         h5858_ywops)，且同机内只有一个程序命中 → 命中它；
      3) 该机只有一个 supervisor 程序 → 直接归属(无歧义)。
    都不满足(多程序且无从判断)则返回 None，宁可不关联也不误关联。"""
    named = [c for c in (cands or []) if c.get('name')]
    if not named:
        return None
    if port:
        try:
            pat = re.compile(r'(?:[:=\s\-])%d(?!\d)' % int(port))
        except (ValueError, TypeError):
            pat = None
        if pat:
            for c in named:
                if pat.search(c.get('command') or ''):
                    return c
    hint_toks = {_core_token(h) for h in (name_hints or ())}
    hint_toks.discard('')
    if hint_toks:
        hit = [c for c in named if _core_token(c.get('name')) in hint_toks]
        if len(hit) == 1:
            return hit[0]
        # 域名首标签常是程序名的前缀（h5858.4307.com ↔ h5858_ywops）。同机内
        # 前缀关系唯一时才认，且要求公共前缀足够长，避免 h5 之类误配。
        pref = []
        for c in named:
            ct = _core_token(c.get('name'))
            for h in hint_toks:
                if len(h) >= 4 and (ct.startswith(h) or h.startswith(ct)) \
                        and min(len(ct), len(h)) >= 4:
                    pref.append(c)
                    break
        if len(pref) == 1:
            return pref[0]
    if len(named) == 1:
        return named[0]
    return None


def _program_groups(prog):
    """采集端给出的 Supervisor 分组，统一成去重后的字符串列表。"""
    out = []
    for g in (prog or {}).get('groups') or []:
        g = str(g or '').strip()
        if g and g not in out:
            out.append(g)
    return out


def _program_group_members(prog):
    out = []
    for name in (prog or {}).get('group_members') or []:
        name = str(name or '').strip()
        if name and name not in out:
            out.append(name)
    return out


def _add_association_evidence(app, item):
    """结构化依据去重；同一轮多个上游成员命中同一条边时只留一份。"""
    if item not in app.association_evidence:
        app.association_evidence.append(item)


def _norm_identifier(value):
    return str(value or '').strip().lower()


def _normalize_abs_path(value):
    """规范 Nginx root / SCM 子目录；不解析符号链接，不替用户猜相对路径。"""
    value = str(value or '').strip()
    if not value or not value.startswith('/') or '$' in value:
        return ''
    # 保留 POSIX 语义，连续分隔符、. 和 .. 统一消掉。
    value = re.sub(r'/+', '/', value)
    value = posixpath.normpath(value)
    if not value.startswith('/'):
        return ''
    return value


def _proxy_pass_link(location_path, proxy_pass, upstream_map):
    """解析一条 location 的 proxy_pass，保留原始口径和解析出的端点。"""
    raw = str(proxy_pass or '').strip()
    if not raw or '$' in raw:
        return []
    match = re.match(r'^(https?)://([^/;]+)', raw, re.IGNORECASE)
    if match:
        scheme, authority = match.group(1).lower(), match.group(2)
    else:
        scheme, authority = 'http', raw.split('/', 1)[0].split(';', 1)[0]
    authority = authority.strip()
    if not authority:
        return []
    if authority in upstream_map:
        out = []
        for member in upstream_map[authority]:
            ip, port = member.get('ip'), member.get('port')
            try:
                port = int(port) if port is not None else None
            except (TypeError, ValueError):
                port = None
            out.append({
                'location': location_path or '/',
                'proxy_pass': raw,
                'target': authority,
                'kind': 'upstream',
                'upstream': authority,
                'host': ip or '',
                'port': port,
                'endpoint_key': ('ipport:%s:%d' % (ip, port)) if ip and port else '',
                'skipped': '' if ip and port else 'upstream 成员缺少明确端点',
            })
        return out
    host, sep, port_text = authority.rpartition(':')
    if sep and port_text.isdigit():
        port = int(port_text)
    else:
        host, port = authority, 443 if scheme == 'https' else 80
    if not _looks_like_ip(host) or not 1 <= port <= 65535:
        return [{
            'location': location_path or '/', 'proxy_pass': raw,
            'target': authority, 'kind': 'unresolved', 'upstream': '',
            'host': host, 'port': port if isinstance(port, int) else None,
            'endpoint_key': '', 'skipped': '不是可识别的 IP:端口目标',
        }]
    return [{
        'location': location_path or '/', 'proxy_pass': raw,
        'target': authority, 'kind': 'direct', 'upstream': '',
        'host': host, 'port': port,
        'endpoint_key': 'ipport:%s:%d' % (host, port), 'skipped': '',
    }]


def _server_route_links(server, upstream_map):
    out = []
    for location in (server or {}).get('locations') or []:
        raw = location.get('proxy_pass') or ''
        if not raw:
            continue
        out.extend(_proxy_pass_link(location.get('path') or '/', raw, upstream_map))
    return out


def _server_root_paths(server):
    out = []
    for entry in (server or {}).get('roots') or []:
        raw = entry.get('path') if isinstance(entry, dict) else entry
        value = _normalize_abs_path(raw)
        if value and value not in out:
            out.append(value)
    return out


_GENERIC_CHECKOUT_DIRS = {
    '/', '/opt', '/var', '/var/www', '/usr', '/usr/share', '/usr/share/nginx',
    '/srv', '/home', '/data', '/app', '/tmp',
}


def _path_is_same_or_parent(parent, child):
    """按路径段判断包含，避免 /opt/ntx_project 误配 /opt/ntx_project_old。"""
    if not parent or not child:
        return False
    parent = parent.rstrip('/') or '/'
    child = child.rstrip('/') or '/'
    if parent == '/':
        return child.startswith('/')
    return child == parent or child.startswith(parent + '/')


# ------------------------------------------------------- 跨源合并（同一应用去重）

# command 里"服务监听端口"的写法（比 discovery_jenkins 的 PORT_RE 更严，避免把
# --redis-port 6379 之类的外部依赖端口当成本服务端口）
_CMD_PORT_RE = re.compile(
    r'(?:--port|--http[=-]?|--server\.port[=:]|-p\s|\b0\.0\.0\.0:'
    r'|\b127\.0\.0\.1:|\blocalhost:)\s*[:=]?\s*(\d{2,5})\b')

# 过于通用、不能作为合并依据的词元（否则所有 www.* / api.* 会被并成一条）
_GENERIC_TOKENS = {
    'www', 'web', 'api', 'app', 'apps', 'test', 'demo', 'dev', 'uat', 'prod',
    'mail', 'ftp', 'admin', 'localhost', 'nginx', 'jenkins', 'supervisor',
    'server', 'service', 'services', 'default', 'static', 'image', 'images',
}


def _cmd_ports(command):
    """从 supervisor/jenkins 的 command 文本里抽出候选监听端口（用于跨源合并键）。"""
    out = set()
    for m in _CMD_PORT_RE.finditer(command or ''):
        try:
            p = int(m.group(1))
        except (ValueError, TypeError):
            continue
        if 1 <= p <= 65535:
            out.add(p)
    return out


def _git_url_upgrade(cur, new):
    """git 字段精确化升级判定：旧值是裸短名（无 / 无 ://，拼不出直达地址）、
    新值是带路径的全址形态（https://…、git@host:组/名、组/名 之外的全址）、
    且两者核心词元一致（同一个仓库的不同存法）→ 允许升级。
    这不违背"绝不覆盖人工内容"红线——短名是自动发现当年的存法，不是人工判断，
    升级只是把同一个仓库从短名换成全址。"""
    cur = str(cur or '').strip()
    new = str(new or '').strip()
    if not cur or not new:
        return False
    if '/' in cur or '://' in cur:      # 旧值已是全址/组名形态，无需升级
        return False
    if '/' not in new:                  # 新值也只是裸短名，没有可升级的信息量
        return False
    return bool(_core_token(cur)) and _core_token(cur) == _core_token(new)


def _core_token(s):
    """把各系统里的名字规约成可跨源比较的"核心词元"。
    tasklist.4307.com → tasklist；https://git/x/h5858_ywops.git → h5858_ywops；
    h5858_ywops → h5858_ywops。取不到/太短/太通用返回 ''。"""
    if not s:
        return ''
    t = str(s).strip().lower()
    if not t or _looks_like_ip(t):
        return ''
    t = t.replace('\\', '/')
    # 候选 identity 形如 h5858_ywops@192.168.2.60，去掉 @IP 尾巴再取词元
    t = re.sub(r'@(?:\d{1,3}\.){3}\d{1,3}$', '', t)
    if '/' in t:                      # git URL → 取仓库短名
        t = t.rsplit('/', 1)[-1]
    if t.endswith('.git'):
        t = t[:-4]
    elif '.' in t:                    # 域名 → 取第一段标签
        t = t.split('.')[0]
    t = t.strip('._-:/ ')
    if len(t) < 3 or t in _GENERIC_TOKENS or not re.search(r'[a-z0-9]', t):
        return ''
    return t


def _strong_keys(a):
    """只合并可以证明指向同一运行对象的事实，不做“名字像/仓库像”的传递。

    过去这里把 job 名、Git 短名、Supervisor 程序名混成同一个 id 键，fuzzy
    键还会在 IP 有交集时按核心词元并记录。三个项目共用一台应用机时，IP
    相同会把这种联想放大成整片合并。现在基础合并只认：

      * 完整的同一个对外域名（同一站点的多个 server 块可以合并）；
      * 完全相同的 (主机, 监听端口)（同一后端进程只能有一组身份）。

    Jenkins job、Supervisor 分组和 SCM 目录的跨源关系，交给后面有唯一性
    前提、带证据的关联阶段，绝不再由短名或 token 直接做全等传递。
    """
    ks = set(a.extra_keys or [])
    for d in a.domains:
        dl = str(d).strip().lower()
        if dl:
            ks.add('dom:%s' % dl)
    return ks


def _richness(a):
    """合并时挑"信息最全"的那条作为基准，保证 nginx 域名/access_log 不丢。"""
    return (
        (4 if a.domains else 0) + (2 if a.supervisor_program else 0)
        + (2 if a.nginx_roots else 0) + (1 if a.supervisor_group else 0)
        + (1 if a.jenkins_job else 0) + (1 if a.nginx_access_log else 0)
        + len(a.server_ips)
    )


def _apps_conflict(a, b):
    """两条候选带着互不相容的域名或运行端点时，任何规则都不得合并它们。

    域名为空的一侧可以是被关联的后端/前端组件；只有两边都有具体域名或
    都有 endpoint 且没有交集，才算冲突。
    """
    ad = set(_norm_identifier(d) for d in (a.domains or []) if d)
    bd = set(_norm_identifier(d) for d in (b.domains or []) if d)
    if ad and bd and not (ad & bd):
        return True
    ae = set(a.extra_keys or [])
    be = set(b.extra_keys or [])
    if ae and be and not (ae & be):
        return True
    return False


def _merge_into(dst, src):
    dst.names |= src.names
    dst.domains |= src.domains
    dst.server_ips |= src.server_ips
    dst.ports |= src.ports
    dst.extra_keys |= src.extra_keys
    dst.absorbed |= src.absorbed
    dst.absorbed.add(src.identity)
    dst.supervisor_group_members |= src.supervisor_group_members
    dst.nginx_roots |= src.nginx_roots
    for link in src.nginx_route_links or []:
        if link not in dst.nginx_route_links:
            dst.nginx_route_links.append(link)
    for anchor in src.proxy_anchors or []:
        if anchor not in dst.proxy_anchors:
            dst.proxy_anchors.append(anchor)
    for item in src.association_evidence or []:
        _add_association_evidence(dst, item)
    # 多 job 取保序并集（前后端分离项目两条候选各带一个 job）
    for j in src.jenkins_jobs or []:
        dst.add_jenkins_job(j)
    if src.jenkins_job:
        dst.add_jenkins_job(src.jenkins_job)
    for f in ('supervisor_program', 'supervisor_group', 'jenkins_job',
              'git_project', 'git_name',
              'app_log_path', 'nginx_access_log', 'nginx_error_log'):
        if not getattr(dst, f) and getattr(src, f):
            setattr(dst, f, getattr(src, f))
    dst.evidence.extend(src.evidence)


def _merge_apps(apps):
    """合并同一运行对象的重复候选；不再按跨系统同名或 IP 相同做联想。

    只认完全相同的域名或完全相同的 (host, port)，并在域名/端口互相冲突时保留
    两条。跨源的项目级归属由 _apply_context_associations 的锚点规则补足。
    """
    items = list(apps.values())
    n = len(items)
    if n < 2:
        return items
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(i, j):
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[max(ri, rj)] = min(ri, rj)

    bucket = {}
    for i, a in enumerate(items):
        for k in _strong_keys(a):
            bucket.setdefault(k, []).append(i)
    edges = []
    for key, group in bucket.items():
        if len(group) < 2:
            continue
        for i in group[1:]:
            # 域名证据优先于端口证据；按顺序增量合并，每次都对两个当前
            # 组件的全部成员做冲突检查，避免“无域名桥”跨两轮传递合并。
            edges.append((0 if key.startswith('dom:') else 1, group[0], i))
    edges.sort(key=lambda item: item[0])
    members = {i: {i} for i in range(n)}
    for _priority, left, right in edges:
        rl, rr = find(left), find(right)
        if rl == rr:
            continue
        if any(_apps_conflict(items[x], items[y])
               for x in members[rl] for y in members[rr]):
            continue
        new_root, old_root = min(rl, rr), max(rl, rr)
        union(rl, rr)
        members[new_root] |= members[old_root]
        members[old_root] = set()

    groups = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(items[i])
    merged = []
    for g in groups.values():
        g.sort(key=_richness, reverse=True)
        base = g[0]
        for other in g[1:]:
            _merge_into(base, other)
        if len(g) > 1:
            base.evidence.append('合并同一应用的 %d 条候选：%s（标识符相同）' % (
                len(g), ', '.join(x.identity for x in g[1:])))
        merged.append(base)
    return merged


def _job_fact(job):
    return {
        'job': job.get('job_name') or '',
        'git_urls': list(job.get('git_urls') or []),
        'checkout_dirs': list(job.get('checkout_dirs') or []),
    }


def _job_owner_map(apps):
    owners = {}
    for idx, app in enumerate(apps):
        for name in (app.jenkins_jobs or []):
            if name:
                owners[name] = idx
        if app.jenkins_job and app.jenkins_job not in owners:
            owners[app.jenkins_job] = idx
    return owners


def _context_association(rule, title, applied, facts, reason):
    return {'rule': rule, 'title': title, 'applied': bool(applied),
            'facts': facts, 'reason': reason}


def _add_group_associations(apps, jobs, edges):
    """分组只对已由反代 host:port 锚定的程序生效，不把同组程序互相合并。"""
    owners = _job_owner_map(apps)
    anchors_by_group = {}
    groups_by_app = {}
    for idx, app in enumerate(apps):
        for anchor in app.proxy_anchors or []:
            if anchor.get('match') != 'host_port':
                continue
            for group in anchor.get('groups') or []:
                gkey = _norm_identifier(group)
                if not gkey:
                    continue
                item = {'app': idx, 'anchor': anchor, 'group': str(group).strip()}
                if item not in anchors_by_group.setdefault(gkey, []):
                    anchors_by_group[gkey].append(item)
                groups_by_app.setdefault(idx, set()).add(gkey)

    for gkey, hits in sorted(anchors_by_group.items()):
        # 像 web/api 这类通用分组名不足以跨系统认项目；宁缺勿错。
        if len(gkey) < 3 or gkey in _GENERIC_TOKENS:
            continue
        anchor_apps = sorted(set(h['app'] for h in hits))
        # 同名 job 是一手证据；仓库短名只是次选。否则当同名后端 job 与
        # 引用同一仓库的前端 job 同时出现时，会被误判为“分组有歧义”。
        matched_jobs = [j for j in jobs
                        if _norm_identifier(j.get('job_name')) == gkey]
        if not matched_jobs:
            matched_jobs = [
                j for j in jobs
                if gkey in set(_norm_identifier(n) for n in (j.get('git_names') or []))
            ]
        if not matched_jobs:
            continue
        facts = {
            'group': hits[0]['group'],
            'anchors': [{
                'host': h['anchor'].get('host'),
                'port': h['anchor'].get('port'),
                'program': h['anchor'].get('program'),
                'groups': list(h['anchor'].get('groups') or []),
                'group_members': list(h['anchor'].get('group_members') or []),
            } for h in hits],
            'jenkins_jobs': [_job_fact(j) for j in matched_jobs],
        }
        title = 'Supervisor 分组 → Jenkins/Git'
        mixed = [i for i in anchor_apps if len(groups_by_app.get(i) or set()) > 1]
        if mixed:
            reason = ('同一候选同时锚定了多个 Supervisor 分组（%s），可能是共享 '
                      'upstream 聚合了多个项目，分组不作为项目桥接依据。' % (
                          '、'.join('、'.join(sorted(groups_by_app[i])) for i in mixed)))
            entry = _context_association('group_to_jenkins', title, False, facts, reason)
            for idx in anchor_apps:
                _add_association_evidence(apps[idx], entry)
            continue
        if len(anchor_apps) > 1:
            reason = ('分组 %s 同时有多个已锚定的 Web 服务候选（%s），未自动合并。' % (
                hits[0]['group'], '、'.join(apps[i].identity for i in anchor_apps)))
            entry = _context_association('group_to_jenkins', title, False, facts, reason)
            for idx in anchor_apps:
                _add_association_evidence(apps[idx], entry)
            continue

        owner = anchor_apps[0]
        outside = sorted(set(owners.get(j.get('job_name')) for j in matched_jobs
                             if owners.get(j.get('job_name')) is not None and
                             owners.get(j.get('job_name')) != owner))
        if not outside:
            continue
        if len(outside) > 1:
            reason = ('分组 %s 匹配到多个独立服务候选中的 Jenkins job（%s），'
                      '无法唯一确定归属，未自动合并。' % (
                          hits[0]['group'], '、'.join(j.get('job_name') or '?' for j in matched_jobs)))
            entry = _context_association('group_to_jenkins', title, False, facts, reason)
            for idx in [owner] + outside:
                _add_association_evidence(apps[idx], entry)
            continue

        target = outside[0]
        jobs_text = '、'.join(j.get('job_name') or '?' for j in matched_jobs)
        programs = '、'.join(sorted(
            set(str(h['anchor'].get('program') or '') for h in hits) - {''}))
        members = '、'.join(sorted(
            set(str(m or '') for h in hits
                for m in (h['anchor'].get('group_members') or [])) - {''}))
        repos = '、'.join(sorted(set(
            url for j in matched_jobs for url in (j.get('git_urls') or []))))
        reason = ('Nginx 反代 → Supervisor 程序 %s 的声明分组 %s，精确匹配 Jenkins job/仓库名 %s；'
                  '随 job 关联对应 Git 仓库%s%s。' % (
                      programs or '?', hits[0]['group'], jobs_text,
                      (' %s' % repos) if repos else '',
                      ('（组内程序：%s）' % members) if members else ''))
        entry = _context_association('group_to_jenkins', title, True, facts, reason)
        edges.append({'a': owner, 'b': target, 'entry': entry})


def _checkout_dirs_for_job(job):
    out = []
    for raw in job.get('checkout_dirs') or []:
        value = _normalize_abs_path(raw)
        if not value or value in _GENERIC_CHECKOUT_DIRS:
            continue
        if value not in out:
            out.append(value)
    return out


def _add_checkout_associations(apps, jobs, edges):
    """把 SCM 绝对检出目录与同 server 内的 Nginx root 通过路径层级关联。"""
    owners = _job_owner_map(apps)
    targets_by_job = {}
    jobs_for_target = {}
    pairs_by_job_target = {}

    for job in jobs:
        jname = job.get('job_name')
        dirs = _checkout_dirs_for_job(job)
        if not jname or not dirs:
            continue
        matched = {}
        for idx, app in enumerate(apps):
            hits = []
            for checkout_dir in dirs:
                for root in sorted(app.nginx_roots or []):
                    if root == '/':
                        continue
                    if _path_is_same_or_parent(checkout_dir, root):
                        hit = (checkout_dir, root)
                        if hit not in hits:
                            hits.append(hit)
            if hits:
                matched[idx] = hits
        if not matched:
            continue
        targets_by_job[jname] = set(matched)
        for idx, hits in matched.items():
            jobs_for_target.setdefault(idx, set()).add(jname)
            pairs_by_job_target[(jname, idx)] = hits

    title = 'Jenkins SCM 检出目录 → Nginx root'
    # 一个 job 对应多个站点候选：不能挑一个猜。
    for jname, target_ids in sorted(targets_by_job.items()):
        if len(target_ids) <= 1:
            continue
        job = next((j for j in jobs if j.get('job_name') == jname), {})
        target_names = '、'.join(apps[i].identity for i in sorted(target_ids))
        reason = ('Jenkins job %s 的 SCM 检出目录同时命中多个服务候选（%s），'
                  '路径关联有歧义，未自动合并。' % (jname, target_names))
        facts = {'job': _job_fact(job), 'candidate_services': target_names}
        entry = _context_association('checkout_to_root', title, False, facts, reason)
        affected = set(target_ids)
        owner = owners.get(jname)
        if owner is not None:
            affected.add(owner)
        for idx in sorted(affected):
            _add_association_evidence(apps[idx], entry)

    for target, jnames in sorted(jobs_for_target.items()):
        if len(jnames) > 1:
            reason = ('同一 Nginx root 对应的 Jenkins 检出目录存在多个 job 候选（%s），'
                      '无法唯一确定前端 job，未自动合并。' % '、'.join(sorted(jnames)))
            facts = {
                'roots': sorted(apps[target].nginx_roots or []),
                'jenkins_jobs': [_job_fact(j) for j in jobs
                                 if j.get('job_name') in jnames],
                'job_names': sorted(jnames),
            }
            entry = _context_association('checkout_to_root', title, False, facts, reason)
            affected = {target}
            for jn in jnames:
                if owners.get(jn) is not None:
                    affected.add(owners[jn])
            for idx in sorted(affected):
                _add_association_evidence(apps[idx], entry)
            continue

        jname = next(iter(jnames))
        if len(targets_by_job.get(jname) or []) != 1:
            continue
        owner = owners.get(jname)
        if owner is None or owner == target:
            continue
        job = next((j for j in jobs if j.get('job_name') == jname), {})
        hits = pairs_by_job_target.get((jname, target)) or []
        facts = {
            'job': _job_fact(job),
            'candidate_service': apps[target].identity,
            'domains': sorted(apps[target].domains or []),
            'path_matches': [{'checkout_dir': d, 'root': r} for d, r in hits],
        }
        paths = '；'.join('%s 包含 %s' % (d, r) for d, r in hits)
        repos = '、'.join(job.get('git_urls') or []) or '（job 未采集到仓库地址）'
        reason = ('Jenkins job %s 的 SCM Check out to a sub-directory 与其 Nginx 站点目录'
                  '在同一路径层级：%s。随 job 关联 Git 仓库 %s。' % (jname, paths, repos))
        entry = _context_association('checkout_to_root', title, True, facts, reason)
        edges.append({'a': target, 'b': owner, 'entry': entry})


def _apply_context_associations(apps, jenkins_data):
    """在现有直接关联与同名合并之后，施加两条需要唯一性/锚点的项目线索。

    分组不是全等键，路径也不做一个可无限传递的文件名键；它们不进入
    _strong_keys。只有这里按明确前提建立的无歧义边才会参与合并。
    """
    jobs = list((jenkins_data or {}).get('jobs') or [])
    if not jobs or len(apps) < 1:
        return apps
    edges = []
    _add_group_associations(apps, jobs, edges)
    _add_checkout_associations(apps, jobs, edges)
    if not edges:
        return apps
    return _merge_with_association_edges(apps, edges)


def _merge_with_association_edges(apps, edges):
    """按无冲突边合并候选；冲突边只留“合并被阻止”的依据。"""
    n = len(apps)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    members = {i: {i} for i in range(n)}
    for edge in edges:
        left, right = edge['a'], edge['b']
        rl, rr = find(left), find(right)
        if rl != rr and any(_apps_conflict(apps[x], apps[y])
                            for x in members[rl] for y in members[rr]):
            # 分组/路径线索本身不足以推翻两个候选各自已有的不同域名或端点。
            blocked = dict(edge['entry'])
            blocked['applied'] = False
            blocked['reason'] = ('合并被阻止：两个候选已有互不相容的域名/运行端点。'
                                 + edge['entry'].get('reason', ''))
            for idx in sorted({left, right}):
                _add_association_evidence(apps[idx], blocked)
                apps[idx].evidence.append(blocked['reason'])
            continue
        _add_association_evidence(apps[left], edge['entry'])
        apps[left].evidence.append(edge['entry']['reason'])
        if rl == rr:
            continue
        new_root, old_root = min(rl, rr), max(rl, rr)
        union(rl, rr)
        members[new_root] |= members[old_root]
        members[old_root] = set()

    groups = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(apps[i])
    result = []
    for group in groups.values():
        group.sort(key=_richness, reverse=True)
        base = group[0]
        for other in group[1:]:
            _merge_into(base, other)
        result.append(base)
    return result


_GENERIC_ANCHOR_SLUGS = set(_GENERIC_TOKENS) | {
    'frontend', 'backend', 'front', 'back', 'dist', 'build', 'public', 'static',
    'html', 'release', 'project', 'projects', 'source', 'src', 'opt', 'data',
}


def _app_project_tokens(app):
    """可用于“部署目录名 == 程序/分组名”的精确词元，不做前缀或模糊匹配。"""
    out = set()
    for value in [app.supervisor_program, app.supervisor_group]:
        token = _norm_identifier(value)
        if token:
            out.add(token)
    for anchor in app.proxy_anchors or []:
        if anchor.get('match') != 'host_port':
            continue
        for value in [anchor.get('program')] + list(anchor.get('groups') or []):
            token = _norm_identifier(value)
            if token:
                out.add(token)
    return out


def _workspace_anchor_slugs(app, jobs_by_name):
    """从已验证的 SCM 检出目录取精确末级目录名，作为项目锚点。

    只收“检出目录等于/包含该站点 root”的目录：这是前端 job 已经得到的路径
    证据，不再从任意名字开头猜项目。排除通用目录名。
    """
    slugs = set()
    anchors = set()
    for job_name in app.jenkins_jobs or []:
        job = jobs_by_name.get(job_name) or {}
        dirs = job.get('checkout_dirs') or []
        for raw in dirs:
            anchor = _normalize_abs_path(raw)
            if not anchor or anchor in _GENERIC_CHECKOUT_DIRS:
                continue
            for root in app.nginx_roots or []:
                if root != '/' and _path_is_same_or_parent(anchor, root):
                    anchors.add(anchor)
                    slug = posixpath.basename(anchor.rstrip('/'))
                    if len(slug) >= 4 and slug.lower() not in _GENERIC_ANCHOR_SLUGS:
                        slugs.add(slug.lower())
                    break
    return anchors, slugs


def _route_reason(links):
    return '；'.join('%s → %s' % (
        link.get('location') or '/', link.get('target') or '?') for link in links)


def _link_fact(link):
    return {k: link.get(k) for k in (
        'location', 'proxy_pass', 'target', 'kind', 'upstream',
        'host', 'port', 'endpoint_key', 'skipped')}


def _ensure_substantive_anchor(app, target_app, links=()):
    """把通过路由/部署目录确认的后端程序写成可用的 host:port 锚点。

    仅适用于 target_app 已被证明有 Supervisor 程序的情况。这样后续分组规则
    可以继续用同一个锚点，但不会凭程序名单独建立关联。
    """
    if not target_app.supervisor_program:
        return
    endpoints = []
    for link in links:
        if (link.get('endpoint_key') in (target_app.extra_keys or [])
                and link.get('host') and link.get('port')):
            endpoints.append((link['host'], int(link['port'])))
    if not endpoints and target_app.ports:
        target_ports = set()
        for value in target_app.ports:
            try:
                target_ports.add(int(value))
            except (TypeError, ValueError):
                pass
        for key in target_app.extra_keys or []:
            if not key.startswith('ipport:'):
                continue
            host, _, port = key[len('ipport:'):].rpartition(':')
            if host and port.isdigit() and int(port) in target_ports:
                endpoints.append((host, int(port)))
    for host, port in endpoints:
        anchor = {
            'host': host, 'port': port,
            'program': target_app.supervisor_program,
            'groups': [target_app.supervisor_group]
                      if target_app.supervisor_group else [],
            'group_members': sorted(target_app.supervisor_group_members or []),
            'match': 'host_port',
        }
        if anchor not in app.proxy_anchors:
            app.proxy_anchors.append(anchor)


def _apply_route_and_workspace_associations(apps, jenkins_data, allow_workspace=True):
    """先认显式 Nginx 路由；路由不清时，用已验证部署目录做唯一锚点。

    站点可以同时引用多个后端。多个后端绝不会仅因同属一个 vhost 就互相合并；
    只有在路由目标或部署目录锚点唯一时，才选一个主后端并入该站点候选。
    """
    jobs = list((jenkins_data or {}).get('jobs') or [])
    jobs_by_name = {j.get('job_name'): j for j in jobs if j.get('job_name')}

    owners_by_endpoint = {}
    for idx, app in enumerate(apps):
        for endpoint in app.extra_keys or []:
            if endpoint.startswith('ipport:'):
                owners_by_endpoint.setdefault(endpoint, set()).add(idx)

    site_users_by_endpoint = {}
    for idx, app in enumerate(apps):
        if not app.domains:
            continue
        for link in app.nginx_route_links or []:
            key = link.get('endpoint_key')
            if key:
                site_users_by_endpoint.setdefault(key, set()).add(idx)

    def add_related(site_idx, related_links, base_facts):
        if not related_links:
            return
        rel_facts = dict(base_facts)
        rel_facts['routes'] = [_link_fact(link) for link in related_links]
        rel = _context_association(
            'nginx_route', 'Nginx 路由 → 关联后端', False, rel_facts,
            '该站点还声明了未并入当前主后端的路由：%s。' % _route_reason(related_links))
        rel['relation'] = 'related'
        _add_association_evidence(apps[site_idx], rel)
        for link in related_links:
            key = link.get('endpoint_key')
            for owner in (owners_by_endpoint.get(key, set()) - {site_idx}) if key else set():
                _add_association_evidence(apps[owner], rel)

    edges = []
    for idx, app in enumerate(apps):
        if not app.domains:
            continue
        links = [link for link in (app.nginx_route_links or [])
                 if link.get('endpoint_key') or link.get('skipped')]
        anchors, slugs = _workspace_anchor_slugs(app, jobs_by_name) if allow_workspace else (set(), set())
        if not links:
            # 有些 nginx 配置把静态站点和 /media/ 反代拆在两个 server 块。
            # 此时没有显式路由；只有经 Jenkins 检出目录验证过的部署目录，
            # 且末级名与唯一 Supervisor 程序精确一致时，才补一条候选边。
            if not allow_workspace or not app.nginx_roots or not slugs:
                continue
            by_anchor = []
            for other, target_app in enumerate(apps):
                if other == idx or not target_app.supervisor_program:
                    continue
                if _apps_conflict(app, target_app):
                    continue
                if _app_project_tokens(target_app) & slugs:
                    by_anchor.append(other)
            if len(by_anchor) == 1:
                chosen = by_anchor[0]
                target_app = apps[chosen]
                fact = {
                    'domains': sorted(app.domains or []), 'routes': [],
                    'match': 'workspace_anchor',
                    'backend': target_app.identity,
                    'workspace_anchors': sorted(anchors),
                    'anchor_slugs': sorted(slugs),
                    'backend_supervisor_program': target_app.supervisor_program or '',
                }
                reason = ('Nginx 站点 root 与 Jenkins 检出目录组成已验证部署目录 %s；'
                          '其末级名与唯一 Supervisor 程序 %s 一致。' % (
                              '、'.join(sorted(anchors)), target_app.supervisor_program or '?'))
                entry = _context_association(
                    'workspace_anchor', '部署目录 → 主后端', True, fact, reason)
                edges.append({'a': idx, 'b': chosen, 'entry': entry})
                _ensure_substantive_anchor(app, target_app)
            continue
        facts = {
            'domains': sorted(app.domains or []),
            'routes': [_link_fact(link) for link in links],
        }
        self_links = [link for link in links if link.get('endpoint_key')
                      and idx in owners_by_endpoint.get(link.get('endpoint_key'), set())]
        if self_links:
            self_facts = dict(facts)
            self_facts['routes'] = [_link_fact(link) for link in self_links]
            reason = 'Nginx 同一站点声明了显式路由：%s。端点已按主机端口精确命中。' % (
                _route_reason(self_links))
            if not any(e.get('rule') == 'nginx_route' and e.get('applied')
                       and e.get('facts', {}).get('routes') == self_facts['routes']
                       for e in app.association_evidence):
                _add_association_evidence(app, _context_association(
                    'nginx_route', 'Nginx 路由 → 后端端点', True, self_facts, reason))
            add_related(idx, [link for link in links if link not in self_links], facts)
            continue

        candidates = set()
        blocked_shared = set()
        for link in links:
            key = link.get('endpoint_key')
            if not key:
                continue
            other_sites = site_users_by_endpoint.get(key, set()) - {idx}
            if other_sites:
                blocked_shared.add(key)
                continue
            for owner in owners_by_endpoint.get(key, set()) - {idx}:
                if not _apps_conflict(app, apps[owner]):
                    candidates.add(owner)

        chosen = None
        via = ''
        if len(candidates) == 1:
            chosen = next(iter(candidates))
            via = 'nginx_route'
        elif len(candidates) > 1:
            by_anchor = [i for i in sorted(candidates)
                         if _app_project_tokens(apps[i]) & slugs]
            if len(by_anchor) == 1:
                chosen = by_anchor[0]
                via = 'workspace_anchor'

        if allow_workspace and chosen is None and not candidates and not blocked_shared and slugs:
            # 域名站点和 /media/ 反代在两个独立 server 块时，用同一已验证
            # 检出目录的末级名匹配唯一 Supervisor 程序/分组。
            by_anchor = []
            for other, target_app in enumerate(apps):
                if other == idx or _apps_conflict(app, target_app):
                    continue
                if _app_project_tokens(target_app) & slugs:
                    by_anchor.append(other)
            if len(by_anchor) == 1:
                chosen = by_anchor[0]
                via = 'workspace_anchor'

        if chosen is not None:
            target_app = apps[chosen]
            selected_links = [link for link in links if link.get('endpoint_key')
                              and chosen in owners_by_endpoint.get(link['endpoint_key'], set())]
            other_links = [link for link in links if link not in selected_links]
            fact = dict(facts)
            if via != 'nginx_route':
                fact['routes'] = [_link_fact(link) for link in selected_links]
            fact.update({
                'match': via,
                'backend': target_app.identity,
                'workspace_anchors': sorted(anchors),
                'anchor_slugs': sorted(slugs),
                'backend_supervisor_program': target_app.supervisor_program or '',
            })
            if via == 'nginx_route':
                reason = ('Nginx 站点显式路由：%s；解析到的运行端点唯一对应 %s，'
                          '将它作为主后端。' % (_route_reason(links), target_app.identity))
                rule = 'nginx_route_primary'
                title = 'Nginx 路由 → 主后端'
            else:
                reason = ('Nginx 站点 root 与 Jenkins 检出目录组成已验证部署目录 %s；'
                          '其末级名与唯一 Supervisor 程序/分组 %s 一致。' % (
                              '、'.join(sorted(anchors)), target_app.supervisor_program or '?'))
                rule = 'workspace_anchor'
                title = '部署目录 → 主后端'
            entry = _context_association(rule, title, True, fact, reason)
            edges.append({'a': idx, 'b': chosen, 'entry': entry})
            # 该后端若来自 Supervisor 兜底候选（没有 Nginx 锚点），这次显式
            # 路由把它补成 host:port 精确锚点，后面的分组桥接才能继续工作。
            _ensure_substantive_anchor(app, target_app, links)
            if selected_links:
                selected_facts = dict(facts)
                selected_facts['routes'] = [_link_fact(x) for x in selected_links]
                selected_entry = _context_association(
                    'nginx_route', 'Nginx 路由 → 主后端端点', True, selected_facts,
                    '站点声明的路由 %s 指向选定的主后端。' % _route_reason(selected_links))
                if not any(e.get('rule') == 'nginx_route' and e.get('applied')
                           and e.get('facts', {}).get('routes') ==
                           selected_facts['routes']
                           for e in app.association_evidence):
                    _add_association_evidence(app, selected_entry)
            if other_links:
                add_related(idx, other_links, facts)
            continue

        if not allow_workspace:
            continue
        # 路由存在但不能唯一归属：保留“站点引用哪些后端”的事实，不合并。
        add_related(idx, links, facts)

    if not edges:
        return apps
    return _merge_with_association_edges(apps, edges)


def correlate(nginx_data, jenkins_data, sup_by_ip):
    """把三处发现源聚合成逻辑应用列表（[_App]）。"""
    apps = {}          # identity -> _App
    sup_index, sup_by_host = _index_supervisor(sup_by_ip)

    def get_app(identity):
        if identity not in apps:
            apps[identity] = _App(identity)
        return apps[identity]

    # ---- 1) Nginx：upstream 名即对外域名，天然把一个应用的多台后端聚成一组 ----
    upstream_to_app = {}
    if nginx_data:
        g_err = nginx_data.get('global_error_log') or ''
        handled_server_ids = set()
        upstream_names = {u.get('name') for u in (nginx_data.get('upstreams') or [])
                          if u.get('name')}
        upstream_map = {
            u.get('name'): (u.get('servers') or [])
            for u in (nginx_data.get('upstreams') or []) if u.get('name')
        }
        # server 块：域名 → access_log / 它 proxy 到哪个 upstream
        srv_by_upstream = {}
        for s in (nginx_data.get('servers') or []):
            targets = set(s.get('proxy_upstreams') or [])
            # 一个 vhost 同时反代多个 upstream（常见于 /api、/admin、/ 分属
            # 不同项目）时，不能把该 vhost 的所有域名复制给每个后端，否则
            # 域名会变成“共享强键”，把所有后端并成一条记录。交给静态站点
            # 分支保留域名/日志/root，等人工确认它的多个后端归属。
            if len(targets) == 1:
                up = next(iter(targets))
                if up in upstream_names:
                    srv_by_upstream.setdefault(up, []).append(s)
        def _attach_supervisor(app, ip, port, name_hints):
            """(ip,port) 精确命中才算运行事实；名字兜底只留候选依据。"""
            matched_by_port = False
            try:
                prog = sup_index.get((ip, int(port))) if port else None
            except (ValueError, TypeError):
                prog = None
            if prog:
                matched_by_port = True
            if not prog:
                prog = _match_prog_on_host(sup_by_host.get(ip), port, name_hints)
            if prog and prog.get('name'):
                groups = _program_groups(prog)
                members = _program_group_members(prog)
                method = 'host_port' if matched_by_port else 'fallback'
                try:
                    port_value = int(port) if port else None
                except (ValueError, TypeError):
                    port_value = None
                anchor = {
                    'host': ip, 'port': port_value, 'program': prog['name'],
                    'groups': groups, 'group_members': members, 'match': method,
                }
                if matched_by_port:
                    app.supervisor_program = prog['name']
                    app.names.add(prog['name'])
                    if groups and not app.supervisor_group:
                        app.supervisor_group = sorted(groups)[0]
                    app.supervisor_group_members.update(members)
                    if prog.get('stdout_logfile'):
                        app.app_log_path = prog['stdout_logfile']
                    for cp in _cmd_ports(prog.get('command')):
                        app.add_ipport(ip, cp)
                    if anchor not in app.proxy_anchors:
                        app.proxy_anchors.append(anchor)
                    reason = ('Nginx 反代目标 %s:%s 精确命中 Supervisor 程序 %s%s。' % (
                        ip, port_value, prog['name'],
                        ('（声明分组 %s）' % '、'.join(groups)) if groups else ''))
                    _add_association_evidence(app, _context_association(
                        'proxy_to_program', 'Nginx 反代 → Supervisor 程序',
                        True, anchor, reason))
                    return True
                # 名字/单程序兜底只说明“可能相关”。不能写成权威程序名，否则
                # 后面 Jenkins 会按这个程序名把毫不相关的 job 拉进来，也污染
                # 服务登记里应展示的运行事实。保留为未应用的候选依据即可。
                reason = ('Nginx 反代目标 %s:%s 未按端口命中，主机内名字线索候选为 '
                          'Supervisor 程序 %s；未自动采信。' % (
                              ip, port_value, prog['name']))
                _add_association_evidence(app, _context_association(
                    'proxy_to_program', 'Nginx 反代 → Supervisor 程序（仅候选）',
                    False, anchor, reason))
                app.evidence.append(reason)
            return False

        for u in (nginx_data.get('upstreams') or []):
            name = u.get('name')
            if not name:
                continue
            app = get_app(name)
            upstream_to_app[name] = app
            app.names.add(name)
            # 域名门槛：upstream 名不是域名时只当名字，不冒充对外域名
            if _looks_like_domain(name):
                app.domains.add(name)
            members = u.get('servers') or []
            # 程序名兜底匹配用的"名字线索"：upstream 名 + 关联 server 块的 server_name
            srv_blocks = srv_by_upstream.get(name, [])
            domain_sets = {
                frozenset(_norm_identifier(sn) for sn in (s.get('server_name') or [])
                          if _looks_like_domain(sn))
                for s in srv_blocks
            }
            domain_sets.discard(frozenset())
            # 同一个 upstream 被多个不同主域名的 vhost 引用：它可能是网关/
            # 共享后端，不能把各域名都塞给这个 upstream 再借域名键合并。
            shared_by_multiple_sites = len(domain_sets) > 1
            name_hints = [name]
            for s in srv_blocks:
                name_hints.extend(s.get('server_name') or [])
            for m in members:
                ip = m.get('ip'); port = m.get('port')
                # upstream 成员可能是域名（如指向另一台 nginx），只收 IP
                if ip and _looks_like_ip(ip):
                    app.add_ip(ip)
                    app.add_port(port)
                    app.add_ipport(ip, port)
                    _attach_supervisor(app, ip, port, name_hints)
            # 关联到该 upstream 的 server 块（域名 + access_log）
            for s in srv_blocks:
                if shared_by_multiple_sites:
                    continue
                for sn in (s.get('server_name') or []):
                    if _looks_like_domain(sn):
                        app.domains.add(sn)
                    app.names.add(sn)
                if s.get('access_log'):
                    app.nginx_access_log = s['access_log']
                if s.get('error_log'):
                    app.nginx_error_log = s['error_log']
                for root in _server_root_paths(s):
                    app.nginx_roots.add(root)
                for link in _server_route_links(s, upstream_map):
                    if link not in app.nginx_route_links:
                        app.nginx_route_links.append(link)
            if shared_by_multiple_sites:
                app.evidence.append(
                    'nginx upstream %s 被多个不同域名共用（%s），域名/root 未自动归属，'
                    '已保留为独立站点候选' % (
                        name, '、'.join('、'.join(sorted(x)) for x in sorted(
                            domain_sets, key=lambda y: tuple(sorted(y))))))
            else:
                for s in srv_blocks:
                    handled_server_ids.add(id(s))
            if not app.nginx_error_log and g_err:
                app.nginx_error_log = g_err
            if members:
                app.evidence.append(
                    'nginx upstream %s → %s' % (
                        name, ','.join('%s:%s' % (m.get('ip'), m.get('port')) for m in members)))
            if app.supervisor_program:
                app.evidence.append('supervisor program %s 命中 ip:port' % app.supervisor_program)
            if app.nginx_access_log:
                app.evidence.append('nginx access_log %s' % app.nginx_access_log)

        # ---- 1b) 直连 IP 反代：proxy_pass http://10.2.20.179[:port]（不经 upstream）----
        # 过去只迭代 upstream 块，这类 server 块整体丢失——域名从未进系统，
        # 是"前后端分离项目（nginx 反代后端机）关联不起来"的最大断点。
        # 现以 server_name 为 identity 建骨架，照走 (ip,port) 匹配 + 主机内程序兜底。
        for s in (nginx_data.get('servers') or []):
            names_ = [sn for sn in (s.get('server_name') or []) if sn]
            targets = set(s.get('proxy_upstreams') or [])
            if not names_ or len(targets) != 1:
                # 没有域名的直连反代（如内部健康检查）挂不上 identity，跳过
                continue
            for pu in (s.get('proxy_upstreams') or []):
                if pu in upstream_names:
                    continue            # 经 upstream 的走上面那条路
                host, _, pport = str(pu).rpartition(':')
                if pport.isdigit() and _looks_like_ip(host):
                    port = int(pport)
                elif _looks_like_ip(pu):
                    host, port = pu, None
                else:
                    continue            # 上游域名等形态，不在此处理
                app = get_app(names_[0])
                handled_server_ids.add(id(s))
                for link in _server_route_links(s, upstream_map):
                    if link not in app.nginx_route_links:
                        app.nginx_route_links.append(link)
                for sn in names_:
                    if _looks_like_domain(sn):
                        app.domains.add(sn)
                    app.names.add(sn)
                for root in _server_root_paths(s):
                    app.nginx_roots.add(root)
                app.add_ip(host)
                app.add_port(port)
                app.add_ipport(host, port)
                hit = _attach_supervisor(app, host, port, names_)
                if s.get('access_log') and not app.nginx_access_log:
                    app.nginx_access_log = s['access_log']
                if s.get('error_log') and not app.nginx_error_log:
                    app.nginx_error_log = s['error_log']
                if not app.nginx_error_log and g_err:
                    app.nginx_error_log = g_err
                app.evidence.append(
                    'nginx %s 反代直连 %s:%s%s' % (
                        names_[0], host, port or '-',
                        '' if not hit else '（命中 supervisor %s）' % app.supervisor_program))

        # ---- 1c) 纯静态 / 多目标 vhost：只保留站点层事实，不猜后端归属 ----
        # 前后端分离项目的站点可能只托管前端产物；这类块此前完全不进候选，
        # 也就无法与 Jenkins 的 SCM 检出目录建立路径关联。
        for s in (nginx_data.get('servers') or []):
            if id(s) in handled_server_ids:
                continue
            names_ = [sn for sn in (s.get('server_name') or []) if sn]
            roots = _server_root_paths(s)
            targets = set(s.get('proxy_upstreams') or [])
            if not names_ or not (roots or targets):
                continue
            app = get_app(names_[0])
            for sn in names_:
                if _looks_like_domain(sn):
                    app.domains.add(sn)
                app.names.add(sn)
            for root in roots:
                app.nginx_roots.add(root)
            for link in _server_route_links(s, upstream_map):
                if link not in app.nginx_route_links:
                    app.nginx_route_links.append(link)
            if s.get('access_log'):
                app.nginx_access_log = s['access_log']
            if s.get('error_log'):
                app.nginx_error_log = s['error_log']
            if not app.nginx_error_log and g_err:
                app.nginx_error_log = g_err
            if targets and len(targets) > 1:
                app.evidence.append(
                    'nginx %s 同时反代多个目标 %s，无法唯一归属后端，未自动合并'
                    % (names_[0], ','.join(sorted(targets))))
            elif roots:
                app.evidence.append('nginx %s 静态站点 root %s' % (
                    names_[0], ','.join(roots)))

    # ---- 2) Jenkins：按唯一运行时端点/程序线索关联；有歧义就保持独立 ----
    if jenkins_data:
        for job in (jenkins_data.get('jobs') or []):
            jname = job.get('job_name')
            if not jname:
                continue
            jips = set(job.get('deploy_ips') or [])
            jprogs = set(job.get('supervisor_programs') or [])
            jports = set(int(p) for p in (job.get('ports') or []) if p)
            git_urls = job.get('git_urls') or []
            git_names = job.get('git_names') or []
            # git_project 存【完整 URL】（服务登记页 Git 徽章直达仓库页要用）；
            # 短名存 git_name 供展示与关联。_core_token 对两者归一出同一个
            # 仓库短名，关联匹配不受影响。历史上这里优先短名，登记里只剩
            # "h3_board" 这种裸短名拼不出直达地址——旧记录由 upsert 的
            # 升级逻辑自愈（见 _git_url_upgrade）。
            git_short = git_names[0] if git_names else ''
            git = (git_urls[0] if git_urls else '') or git_short
            matched = None
            # Jenkins 的 deploy_ips 是 config.xml 里所有 <string> 文本抓出来的
            # 候选，可能同时包含 Nginx、数据库、构建机等地址。它们只能作为
            # “辅助找候选”，绝不能直接写进服务的 server_ips，也不能用
            # jips & 端口 的集合交集后随便挑第一条。只在能唯一确定时关联。
            endpoint_keys = set()
            for ip in jips:
                if not _looks_like_ip(ip):
                    continue
                for p in jports:
                    if 1 <= int(p) <= 65535:
                        endpoint_keys.add('ipport:%s:%d' % (ip, int(p)))
            endpoint_matches = [app for app in apps.values()
                                if endpoint_keys & set(app.extra_keys or [])]
            program_host_matches = [
                app for app in apps.values()
                if jprogs and jprogs & {app.supervisor_program}
                and (not jips or jips & app.server_ips)
            ]
            program_matches = [app for app in apps.values()
                               if jprogs and jprogs & {app.supervisor_program}]

            candidates = []
            if endpoint_matches:
                candidates = endpoint_matches
                # 端点之外还有明确的 supervisorctl 程序线索时，可作为二次收窄，
                # 但不能跨到另一条没有端点证据的记录上。
                narrowed = [app for app in candidates
                            if jprogs and jprogs & {app.supervisor_program}]
                if len(narrowed) == 1:
                    candidates = narrowed
            elif program_host_matches:
                candidates = program_host_matches
            elif not jips and program_matches:
                # 只有 job 完全没有部署 IP 时，明确写出的 supervisor 程序名
                # 才能作为唯一候选；job 已给出明确 IP 却对不上，绝不远端挂接。
                candidates = program_matches

            if len(candidates) == 1:
                matched = candidates[0]
            elif len(candidates) > 1:
                reason = ('Jenkins job %s 的部署/程序线索同时命中多个服务候选（%s），'
                          '未自动归并。' % (
                              jname, '、'.join(app.identity for app in candidates)))
                entry = _context_association(
                    'jenkins_ambiguous', 'Jenkins 部署线索', False,
                    {'job': jname, 'deploy_ips': sorted(jips),
                     'supervisor_programs': sorted(jprogs),
                     'ports': sorted(jports),
                     'candidate_services': sorted(app.identity for app in candidates)},
                    reason)
                for app in candidates:
                    _add_association_evidence(app, entry)
                    app.evidence.append(reason)

            if matched:
                matched.add_jenkins_job(jname)
                matched.names.add(jname)
                if git_short:
                    matched.names.add(git_short)
                if git and (not matched.git_project
                            or _git_url_upgrade(matched.git_project, git)):
                    matched.git_project = git
                    matched.git_name = matched.git_name or git_short
                matched.evidence.append('jenkins job %s（依据唯一运行时端点/程序线索）%s' % (
                    jname, ('(git %s)' % git) if git else ''))
            else:
                # 独立 Jenkins 候选必须有内部唯一身份；若它和某个 upstream/
                # 站点同名，get_app(jname) 会直接复用现成记录，绕过上面所有
                # 唯一性守卫。展示名仍由 jenkins_job 决定。
                app = get_app('jenkins-job:%s' % jname)
                app.add_jenkins_job(jname)
                app.names.add(jname)
                if git:
                    app.git_project = git
                    app.git_name = git_short
                if git_short:
                    app.names.add(git_short)
                app.evidence.append('jenkins job %s（未与 nginx/supervisor 关联上，独立候选）' % jname)

    # ---- 3) 兜底：没被 nginx/jenkins 覆盖到的 supervisor 程序，各自成候选 ----
    covered = set()
    for app in apps.values():
        if app.supervisor_program:
            for ip in app.server_ips:
                covered.add((ip, app.supervisor_program))
    for ip, progs in sup_by_ip.items():
        for p in progs:
            nm = p.get('name')
            if not nm or (ip, nm) in covered:
                continue
            identity = '%s@%s' % (nm, ip)
            app = get_app(identity)
            app.names.add(nm)
            app.supervisor_program = nm
            app.supervisor_group = (_program_groups(p) or [''])[0]
            app.supervisor_group_members.update(_program_group_members(p))
            app.add_ip(ip)
            app.add_port(p.get('port'))
            # ip:port 连接键：既用采集到的 port，也从 command 里抽（Windows 常抽不到
            # port 字段，但 command 里写着 --port 8878），供与 nginx upstream 合并
            app.add_ipport(ip, p.get('port'))
            for cp in _cmd_ports(p.get('command')):
                app.add_ipport(ip, cp)
            if p.get('stdout_logfile'):
                app.app_log_path = p['stdout_logfile']
            app.evidence.append('supervisor program %s@%s（仅本机发现）' % (nm, ip))
            covered.add((ip, nm))

    # ---- 4) 跨源合并：把"实际是同一个应用"的多条候选并成一条 ----
    merged = _merge_apps(apps)
    # ---- 5) 显式 Nginx location 路由先建立站点→后端主关系 ----
    merged = _apply_route_and_workspace_associations(
        merged, jenkins_data, allow_workspace=False)
    # ---- 6) 锚点约束的分组 / 检出路径关联（不进入通用同名键）----
    merged = _apply_context_associations(merged, jenkins_data)
    # ---- 7) 部署目录唯一锚点；再次纳入上下文关联后新产生的路由证据 ----
    merged = _apply_route_and_workspace_associations(merged, jenkins_data)
    # 路由选定主后端后会补上 host:port 锚点，需要再让分组/路径规则消费一次。
    merged = _apply_context_associations(merged, jenkins_data)
    merged = _apply_route_and_workspace_associations(merged, jenkins_data)

    # ---- 补 os_type / port 落定 ----
    result = []
    for app in merged:
        if not app.server_ips and not app.domains and not app.jenkins_job:
            continue
        result.append(app)
    return result


def _looks_like_ip(s):
    parts = str(s).split('.')
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or not (0 <= int(p) <= 255):
            return False
    return True


_DOMAIN_RE = re.compile(r'^(?=.{4,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
                        r'(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$',
                        re.IGNORECASE)


def _looks_like_domain(s):
    """域名门槛：upstream 名（如 ntx_backend）不是域名，不许冒充对外域名进
    domains——那是"nginx 里没启用的项被带进来"的主要来源之一。含点、非纯 IP、
    非 nginx 通配占位（_）、字符合法才算。"""
    s = str(s or '').strip().rstrip('.')
    if not s or s == '_' or _looks_like_ip(s):
        return False
    return bool(_DOMAIN_RE.match(s))


# ------------------------------------------------------------------ 落库

def _choose_canonical(app):
    for cand in (app.supervisor_program, app.jenkins_job):
        if cand:
            return cand
    if app.domains:
        return sorted(app.domains)[0]
    return app.identity


def _merge_list(old, new):
    out = list(old or [])
    for x in (new or []):
        if x not in out:
            out.append(x)
    return out


def upsert_apps(apps, initiated_by='system'):
    """把聚合后的应用写入 ServiceRegistry。
    - 不存在 → 新建 candidate(source=auto)。
    - 已存在且 confirmed/manual → 只并集补充 aliases/domains/server_ips、填补空字段，绝不覆盖人工内容。
    - 已存在且 candidate+auto → 刷新为最新发现结果。
    返回统计 dict。"""
    from opsanalysis.models import ServiceRegistry

    created = 0; updated = 0; skipped = 0; retired = 0; excluded_hits = 0
    stamp = datetime.now().strftime('%Y-%m-%d %H:%M')
    live_names = set()        # 本次发现真实产出的记录名（含冲突后缀）
    alias_owner = {}          # 别名 → 它现在归属的记录名
    # 排除墓碑：管理员"排除"过的登记（status=excluded），本轮发现的候选凡与它的
    # 任何一个标识（统一名/别名/域名/程序名/job 名）撞上，一律不再建——
    # 否则"删掉的 nginx 未启用项"每轮发现都会原样冒回来。
    excluded_tokens = set()
    for row in ServiceRegistry.objects.filter(status='excluded'):
        excluded_tokens.add((row.canonical_name or '').strip().lower())
        for n in (row.aliases or []) + (row.domains or []):
            excluded_tokens.add(str(n).strip().lower())
        if row.supervisor_program:
            excluded_tokens.add(row.supervisor_program.strip().lower())
        for j in row.all_jenkins_jobs:
            excluded_tokens.add(j.strip().lower())
    excluded_tokens.discard('')

    def _excluded_hit(canonical, app):
        if canonical in excluded_tokens:
            return True
        for n in list(app.names) + list(app.domains):
            if str(n).strip().lower() in excluded_tokens:
                return True
        if app.supervisor_program and app.supervisor_program.strip().lower() in excluded_tokens:
            return True
        for j in (app.jenkins_jobs or []):
            if j.strip().lower() in excluded_tokens:
                return True
        return False

    for app in apps:
        canonical = _choose_canonical(app)
        if not canonical:
            skipped += 1; continue
        if excluded_tokens and _excluded_hit(canonical.strip().lower(), app):
            excluded_hits += 1; continue
        aliases = sorted(n for n in app.names if n and n != canonical)
        domains = sorted(app.domains)
        server_ips = sorted(app.server_ips)
        port = sorted(app.ports)[0] if app.ports else None
        supervisor_group = app.supervisor_group or ''
        nginx_roots = sorted(app.nginx_roots or [])
        evidence = list(app.association_evidence or [])
        os_type = 'unknown'
        if server_ips:
            os_type = detect_os_type(server_ips[0])
        confidence = '自动发现(%s)：%s' % (stamp, '；'.join(app.evidence)) if app.evidence \
            else '自动发现(%s)' % stamp

        # canonical 冲突处理：若同名记录属于"另一个应用"（ip/port 无交集），加后缀区分
        qs_name = canonical
        existing = ServiceRegistry.objects.filter(canonical_name=qs_name).first()
        if existing:
            ex_ips = set(str(x) for x in (existing.server_ips or []))
            overlap = ex_ips & set(server_ips)
            same_port = (existing.port in (port, None)) or (port is None)
            if not overlap and not same_port and (server_ips or port):
                suffix = (':%s' % port) if port else ('@%s' % (server_ips[0] if server_ips else 'x'))
                qs_name = (canonical + suffix)[:128]
                existing = ServiceRegistry.objects.filter(canonical_name=qs_name).first()

        live_names.add(qs_name)
        for n in app.names:
            if n and n != qs_name:
                alias_owner.setdefault(n, qs_name)
        for n in app.absorbed:
            if n and n != qs_name:
                alias_owner.setdefault(n, qs_name)

        if existing is not None and existing.status == 'excluded':
            # 同名记录是排除墓碑：不建新的、也不回写墓碑（保持它的占位语义）
            excluded_hits += 1
            continue

        if existing is None:
            ServiceRegistry.objects.create(
                canonical_name=qs_name, aliases=aliases, domains=domains,
                server_ips=server_ips, os_type=os_type, port=port,
                supervisor_program=app.supervisor_program or '',
                supervisor_group=supervisor_group,
                jenkins_job=app.jenkins_job or '',
                jenkins_jobs=list(app.jenkins_jobs or []),
                git_project=app.git_project or '',
                app_log_path=app.app_log_path or '',
                nginx_access_log=app.nginx_access_log or '',
                nginx_error_log=app.nginx_error_log or '',
                nginx_roots=nginx_roots,
                association_evidence=evidence,
                status='candidate', source='auto',
                confidence=confidence,
            )
            created += 1
            continue

        # 已存在：并集补充 + 填空；confirmed/manual 不覆盖人工字段
        changed = False
        auto_owned = (existing.status == 'candidate' and existing.source == 'auto')
        if auto_owned:
            # 机器拥有的候选是由本轮采集证据推导出来的“投影”，必须整组替换。
            # 老实现只做并集，曾把一次误配的域名/job/server_ip 永久留在记录里，
            # 下一次发现又把这些污染值当依据，越跑越错。自动记录每次按本轮
            # 结果重置（包括清空已经消失的旧值），人工记录则走下面的保守分支。
            desired = (
                ('aliases', list(aliases)), ('domains', list(domains)),
                ('server_ips', list(server_ips)), ('port', port),
                ('os_type', os_type),
                ('supervisor_program', app.supervisor_program or ''),
                ('supervisor_group', supervisor_group),
                ('jenkins_job', app.jenkins_job or ''),
                ('jenkins_jobs', list(app.jenkins_jobs or [])),
                ('git_project', app.git_project or ''),
                ('app_log_path', app.app_log_path or ''),
                ('nginx_access_log', app.nginx_access_log or ''),
                ('nginx_error_log', app.nginx_error_log or ''),
                ('nginx_roots', nginx_roots),
                ('association_evidence', evidence),
            )
            for field, value in desired:
                if getattr(existing, field) != value:
                    setattr(existing, field, value); changed = True
        else:
            # 人工确认/登记的记录：只补空和追加，绝不覆盖人工内容。
            # git 字段精确化升级只允许“同一仓库从裸短名升级为全址”这一种。
            if app.git_project and _git_url_upgrade(existing.git_project, app.git_project):
                existing.git_project = app.git_project
                changed = True
            new_aliases = _merge_list(existing.aliases, aliases)
            new_domains = _merge_list(existing.domains, domains)
            new_ips = _merge_list(existing.server_ips, server_ips)
            if new_aliases != (existing.aliases or []):
                existing.aliases = new_aliases; changed = True
            if new_domains != (existing.domains or []):
                existing.domains = new_domains; changed = True
            if new_ips != (existing.server_ips or []):
                existing.server_ips = new_ips; changed = True
            if app.jenkins_jobs and not (existing.jenkins_jobs or []):
                existing.jenkins_jobs = list(app.jenkins_jobs); changed = True
            if supervisor_group and not existing.supervisor_group:
                existing.supervisor_group = supervisor_group; changed = True
            merged_roots = _merge_list(existing.nginx_roots, nginx_roots)
            if merged_roots != (existing.nginx_roots or []):
                existing.nginx_roots = merged_roots; changed = True
            merged_evidence = list(existing.association_evidence or [])
            for item in evidence:
                if item not in merged_evidence:
                    merged_evidence.append(item); changed = True
            existing.association_evidence = merged_evidence
            for field, val in (('port', port), ('os_type', os_type),
                               ('supervisor_program', app.supervisor_program),
                               ('jenkins_job', app.jenkins_job),
                               ('git_project', app.git_project),
                               ('app_log_path', app.app_log_path),
                               ('nginx_access_log', app.nginx_access_log),
                               ('nginx_error_log', app.nginx_error_log)):
                if val in (None, '', 'unknown'):
                    continue
                if getattr(existing, field) in (None, '', 'unknown', 0):
                    setattr(existing, field, val); changed = True
        if changed:
            # 机器记录：confidence 用最新一次发现替换（避免反复发现导致无限增长）；
            # 人工记录：追加，保留历史佐证。
            if auto_owned:
                existing.confidence = confidence
            else:
                existing.confidence = (existing.confidence + '\n' if existing.confidence else '') + confidence
            existing.save()
            updated += 1
        else:
            skipped += 1

    # ---- 清理"陈旧拆分记录"----
    # 本次发现把同一个应用的多条候选合并后，旧记录的 canonical_name 已变成合并后
    # 记录的别名（如旧的 tasklist.4307.com / h5858_ywops@10.2.x.x 现都归到一条）。
    # 只删机器自己产出的 candidate+auto；人工 confirmed/manual 一律不碰（红线）。
    # 删除是可逆的：下次发现会按最新规则重新生成，且合并后记录已带齐全部字段；
    # 历史排查任务不会丢（AnalysisTask.service 是 SET_NULL，只断开关联）。
    stale = list(ServiceRegistry.objects.filter(status='candidate', source='auto'))
    for old in stale:
        nm = old.canonical_name
        if nm in live_names:
            continue
        owner = alias_owner.get(nm)
        if owner and owner in live_names:
            old.delete()
            retired += 1
            logger.info('清理陈旧拆分记录 %s → 已并入 %s', nm, owner)

    return {'created': created, 'updated': updated, 'skipped': skipped,
            'retired': retired, 'excluded_hits': excluded_hits,
            'total_apps': len(apps)}


# ------------------------------------------------------------------ 编排

def mark_services_online(alive_ips):
    """把"本次发现确认在线"的服务器 IP 对应的服务登记，刷新 last_online_at=now。

    仅按主机可达性(能 ping 通/能采到 supervisor)判定"在线"，据此在列表里显示
    "最近在线多久"。长期关机/停用的机器不会被刷新，其 last_online_at 会停在
    上次在线时间，从而自然暴露"已停很久"的应用。返回被刷新的记录数。"""
    from django.utils import timezone
    from opsanalysis.models import ServiceRegistry
    alive = set(str(x) for x in (alive_ips or []))
    if not alive:
        return 0
    now = timezone.now()
    n = 0
    for svc in ServiceRegistry.objects.all():
        ips = set(str(x) for x in (svc.server_ips or []))
        if ips & alive:
            # 只更新 last_online_at，不动 updated_at(它表示"内容"变更)
            ServiceRegistry.objects.filter(pk=svc.pk).update(last_online_at=now)
            n += 1
    return n


def _proxy_target_host(target):
    """从 nginx 反代目标取可扫描的 IPv4；upstream 名/域名/变量留给其他规则。"""
    value = str(target or '').strip()
    if not value or '$' in value:
        return ''
    value = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', '', value)
    value = value.split('/', 1)[0]
    host, sep, port = value.rpartition(':')
    if sep and port.isdigit():
        return host if _looks_like_ip(host) else ''
    return value if _looks_like_ip(value) else ''


def _supervisor_scan_hosts(nginx_data, jenkins_data):
    """自动推导 supervisor 采集范围，只认实际运行时入口。

    Jenkins config.xml 里的 IP 只是构建参数/命令文本，不能证明是运行时主机；
    过去把它们加入扫描范围，会把仅运行 Nginx/构建任务的机器也采成应用。
    需要额外采集的机器仍由 SUPERVISOR_HOSTS 显式登记。
    """
    found = set()
    upstream_names = set()
    if nginx_data:
        upstream_names = {u.get('name') for u in (nginx_data.get('upstreams') or [])
                          if u.get('name')}
        for u in (nginx_data.get('upstreams') or []):
            for member in (u.get('servers') or []):
                ip = member.get('ip')
                if ip and _looks_like_ip(ip):
                    found.add(ip)
        for server in (nginx_data.get('servers') or []):
            for target in (server.get('proxy_upstreams') or []):
                if target in upstream_names:
                    continue
                host = _proxy_target_host(target)
                if host:
                    found.add(host)
    return sorted(found)


def run_discovery(initiated_by='system'):
    """执行一次完整只读发现，返回 {'ok','summary','stats','errors'}。"""
    errors = []
    nginx_data = None
    jenkins_data = None
    try:
        nginx_data = collect_nginx(initiated_by=initiated_by)
        if nginx_data is None and _cfg().get('NGINX_HOST'):
            errors.append('nginx 采集失败或未返回')
    except Exception as e:
        errors.append('nginx 采集异常: %s' % e)
    try:
        jenkins_data = collect_jenkins(initiated_by=initiated_by)
        if jenkins_data is None and _cfg().get('JENKINS_HOST'):
            errors.append('jenkins 采集失败或未返回')
    except Exception as e:
        errors.append('jenkins 采集异常: %s' % e)

    # supervisor 扫描范围：显式配置 > nginx/jenkins 发现的部署 IP
    hosts = list(_cfg().get('SUPERVISOR_HOSTS') or [])
    if not hosts:
        hosts = _supervisor_scan_hosts(nginx_data, jenkins_data)

    sup_by_ip = {}
    alive_ips = set()
    offline_ips = []
    for ip in hosts:
        # 先探存活：明确不在线(关机)的机器直接跳过，不再下发采集，省时也避免误报不可达。
        # 无法判定(None，多为 ICMP 被拦)时保守起见照常采集。
        alive = host_alive(ip)
        if alive is False:
            offline_ips.append(ip)
            continue
        if alive is True:
            alive_ips.add(ip)
        try:
            progs = collect_supervisor(ip, initiated_by=initiated_by)
            if progs:
                sup_by_ip[ip] = progs
                alive_ips.add(ip)   # 能采到程序即证明在线
        except Exception as e:
            errors.append('supervisor 采集异常 %s: %s' % (ip, e))

    apps = correlate(nginx_data, jenkins_data, sup_by_ip)
    stats = upsert_apps(apps, initiated_by=initiated_by)
    online_marked = mark_services_online(alive_ips)
    if offline_ips:
        errors.append('已跳过 %d 台未开机/不可达服务器（不下发采集）：%s'
                      % (len(offline_ips), ', '.join(offline_ips)))
    summary = {
        'nginx_host': _cfg().get('NGINX_HOST') or '',
        'jenkins_host': _cfg().get('JENKINS_HOST') or '',
        'upstreams': len((nginx_data or {}).get('upstreams') or []),
        'jenkins_jobs': len((jenkins_data or {}).get('jobs') or []),
        'supervisor_hosts': len(sup_by_ip),
        'offline_hosts': offline_ips,
        'online_marked': online_marked,
    }
    logger.info('ops discovery 完成: %s stats=%s errors=%s', summary, stats, errors)
    return {'ok': True, 'summary': summary, 'stats': stats, 'errors': errors}
