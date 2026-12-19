"""链路拓扑：把"平台实际依赖什么"拼成一张图，节点来自推导、边有两种来源。

两种边的来源必须**分开标色、分开措辞**，这是本模块最重要的一条诚实约束：
  declared  配置声明的依赖。来自 settings 与各业务表，是"平台设计上要连谁"。
            这类边永远存在，与探测结果无关；探测只决定它画成绿还是红。
  business  业务归属。来自 ServiceRegistry（应用 → 部署在哪台主机）。
            candidate 是自动发现的猜测，猜测画成实线就等于替人做了一个他没做过的确认，
            所以只画 confirmed，待确认条数只进口径说明。

2026-12 起不再有第三种边"observed（观测通信）"：它来自防火墙模块采集的
CommunicationRelation，防火墙模块下线后没有数据来源。于是"主机之间实际谁在连谁"
这项观测能力随之消失——这是一处真实的能力缺口，图例里如实写明，不用别的东西伪装它。
"""
import logging

from linkboard.services import targets

logger = logging.getLogger(__name__)

# 图中心那个节点：运维平台自己。它不是探测目标（平台不会去探自己），
# 但所有 declared 边都要有个起点，用显式节点比让 ECharts 凭空补一个要诚实。
PLATFORM_KEY = 'platform:itops'
PLATFORM_LABEL = '信息系统运维平台'

# 每种推导分组挂在谁下面：控制机/数据库/队列是平台自己直连的，
# 其余全都经由控制机执行——这既是事实，也解释了"控制机一挂，下面整片变灰"。
PARENT_BY_GROUP = {
    'ctrl': PLATFORM_KEY,
    'infra': PLATFORM_KEY,
    'edge': 'ctrl',
    'build': 'ctrl',
    'svc': 'ctrl',
    'host': 'ctrl',
}


def _platform_node():
    return {'key': PLATFORM_KEY, 'label': PLATFORM_LABEL, 'category': 'platform',
            'ip': '', 'port': None, 'group': 'platform'}


def _bucket_of(t):
    """纳管主机按 /24 归桶。生产上百台全画进图必然糊成一团，先按网段折叠才谈得上读。

    归桶口径只在这里算：前端拿到的 `bucket` 是个不透明的串，它只负责按串分组计数，
    不许再从 ip 自己切一遍——那样同一个网段会有两套边界定义。
    只有 host 参与：控制机、基础设施、业务服务本来就没几个，折叠反而看不清。
    非 IPv4（IPv6 等）返回空串 = 不归桶、单独画，宁多不乱。
    """
    if t['category'] != 'host':
        return ''
    ip = t['ip']
    parts = ip.split('.')
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return ''
    return '%s.0/24' % '.'.join(parts[:3])


def _node_from_target(t):
    return {'key': t['node_key'], 'label': t['label'] or t['node_key'],
            'category': t['category'], 'ip': t['ip'], 'port': t['port'],
            'group': t['group'], 'bucket': _bucket_of(t)}


def _proto(t):
    """边上标一句"用什么协议连"，只按端口认，不做任何猜测性识别。"""
    port = int(t['port'])
    if port == 22:
        return 'SSH'
    if port == 5985:
        return 'WinRM'
    if port == 3306:
        return 'MySQL'
    if port == 6379:
        return 'Redis'
    if port == 80:
        return 'HTTP'
    if port == 443:
        return 'HTTPS'
    return 'TCP'


def _declared_edges(catalog):
    """每个推导目标一条 declared 边，起点按 PARENT_BY_GROUP 决定。"""
    ctrl_key = next((t['node_key'] for t in catalog if t['group'] == 'ctrl'), '')
    edges, seen = [], set()
    for t in catalog:
        parent = PARENT_BY_GROUP.get(t['group'], PLATFORM_KEY)
        if parent == 'ctrl':
            # 控制机自己没进清单（地址是占位符）时，这些边就没有合法起点：
            # 宁可少画一层，也不把"经过控制机"的边凭空接到平台身上。
            if not ctrl_key:
                continue
            parent = ctrl_key
        if parent == t['node_key']:
            continue
        sig = (parent, t['node_key'])
        if sig in seen:
            continue
        seen.add(sig)
        edges.append({'source': parent, 'target': t['node_key'], 'kind': 'declared',
                      'label': '%s:%s' % (_proto(t), t['port']), 'confirmed': True})
    return edges


def _business_edges(catalog):
    """应用 → 部署主机（只画已确认的）。"""
    host_by_ip = {t['ip']: t['node_key'] for t in catalog if t['category'] == 'host'}
    edges = []
    try:
        from opsanalysis.models import ServiceRegistry
    except Exception:
        logger.warning('服务登记表不可用，业务归属边为空', exc_info=True)
        return edges, {'candidate': 0, 'confirmed': 0}
    n_cand = ServiceRegistry.objects.filter(status='candidate').count()
    rows = (ServiceRegistry.objects.filter(status='confirmed').order_by('canonical_name')
            .values('canonical_name', 'server_ips'))
    n_conf = 0
    for row in rows:
        name = (row['canonical_name'] or '').strip()
        if not name:
            continue
        app_key = 'app:%s' % targets._safe_key(name.replace(' ', ''))
        hit = False
        for ip in (row['server_ips'] or []):
            tip = targets.valid_ip(ip)
            host_key = host_by_ip.get(tip, '')
            if not tip or not host_key:
                continue
            edges.append({'source': app_key, 'target': host_key, 'kind': 'business',
                          'label': '部署于', 'confirmed': True})
            hit = True
        n_conf += 1 if hit else 0
    return edges, {'candidate': n_cand, 'confirmed_linked': n_conf,
                   'confirmed_total': len(rows)}


def _fallback_tier(group):
    """按 PARENT_BY_GROUP 数一跳：挂在平台下的是第 1 列，挂在控制机下的是第 2 列。"""
    if group == 'platform':
        return 0
    return 1 if PARENT_BY_GROUP.get(group, PLATFORM_KEY) == PLATFORM_KEY else 2


def _tiers(nodes, declared):
    """给每个节点定一列：从平台出发、沿**配置声明**的边走了几跳。

    图上按列摆位只编码跳数这一件事，不编码重要程度或流量。业务应用不是 TCP 端点、
    不参与探活，只能靠"部署于"挂到主机上，所以一律放在最后一列，
    这样那条业务归属的线是相邻两列之间的短线，而不是横穿整张图的长线。

    走不到（declared 边因为控制机地址是占位符而没画出来）的节点按 PARENT_BY_GROUP
    回落到它本该在的那一列，不能统统塞到最后一列——那会让"控制机没配好"看起来
    像"这批主机跟平台隔了很远"。
    """
    by_key = {n['key']: n for n in nodes}
    for n in nodes:                       # 先给一个按分组的兜底值
        n['tier'] = _fallback_tier(n['group'])
    depth = {PLATFORM_KEY: 0}
    frontier = [PLATFORM_KEY]
    while frontier:
        nxt = []
        for e in declared:
            if e['source'] in depth and e['target'] not in depth and e['target'] in by_key:
                depth[e['target']] = depth[e['source']] + 1
                nxt.append(e['target'])
        frontier = nxt
    for k, d in depth.items():
        if k in by_key:
            by_key[k]['tier'] = d
    last = max([n['tier'] for n in nodes if not n['key'].startswith('app:')] or [0]) + 1
    for n in nodes:
        if n['key'].startswith('app:'):
            n['tier'] = last
    return nodes


def build(catalog=None):
    """返回 {'nodes', 'edges', 'stats'}。

    catalog 传 `targets.build_targets()[0]`；留空则自己推导（便于单测与复用）。
    节点状态不在这里填——状态属于探测结果，由 serializers 那层按 node_key 贴上去，
    这样"拓扑长什么样"和"这一轮探出什么"各自只有一个归属者。
    """
    if catalog is None:
        catalog = targets.build_targets()[0]
    nodes = [_platform_node()] + [_node_from_target(t) for t in catalog]
    declared = _declared_edges(catalog)
    business, biz_stats = _business_edges(catalog)
    # 业务归属的应用节点也要进图，否则边的起点是个不存在的名字。
    # 它不是 TCP 端点、不参与探测，所以 category='app'，serializers 会给它"不适用"的状态。
    known = {n['key'] for n in nodes}
    for e in business:
        for k in (e['source'], e['target']):
            if k.startswith('app:') and k not in known:
                known.add(k)
                nodes.append({'key': k, 'label': k[4:], 'category': 'app',
                              'ip': '', 'port': None, 'group': 'app'})
    edges = [e for e in declared + business
             if e['source'] in known and e['target'] in known]
    _tiers(nodes, declared)
    return {'nodes': nodes, 'edges': edges,
            'stats': {'declared': len(declared), 'business': len(business),
                      'business_detail': biz_stats}}
