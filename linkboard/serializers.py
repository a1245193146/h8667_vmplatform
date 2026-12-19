"""看板载荷：拓扑 + 最近一轮探测结果 + 连续离线 + 可用率 + 轮播告警。

口径与报表侧**同源**，这一点必须写在最显眼处：
  · 可用率分母只含在线与离线，**unknown 既不进分子也不进分母**。
    进分母会压低可用率（把"探测失败"算成"服务不可用"），
    进分子等于拿"没探到"冒充"活着"。与 reports/services/metrics_stability.py 一致。
  · 连续离线轮数只在**相邻轮次**之间累加；中间缺轮（那轮没探这个目标）就中断，
    绝不跨缺口接续——否则一个一直在恢复又失败的目标会被算成"长期离线"。
  · 最近一轮超过 STALE_FACTOR × 周期没来，整板降级为"无法判定"（reason=round_stale），
    每个节点都不许显示成绿色。停摆时给出一个"看起来正常"的看板，比不给看板更糟。

页面与报表的关系：这里算的是"此刻这块屏"，报表算的是"那一段时间"。
两者读同一张 ProbeRun/ProbeResult，不各存一份数。
"""
import logging
from datetime import timedelta

from django.db.models import Case, Count, When
from django.utils import timezone

from linkboard.models import ProbeResult, ProbeRun
from linkboard.services import targets, topology
from linkboard.services.probe import cfg, interval_min, stale_limit

logger = logging.getLogger(__name__)

LOOKBACK_ROUNDS = 6          # 连续离线最多往回看几轮
TREND_ROUNDS = 48            # 存活曲线取最近多少轮（约 4 小时 @5 分钟）
CAROUSEL_MAX = 12
REASON_TEXT = {
    'round_failed': '本轮探测失败',
    'no_probe_tool': '控制机缺少探测工具',
    'no_output': '本轮没有回行',
    'truncated': '输出被读超时截断',
    'not_probed_over_cap': '超出每轮目标上限，本轮未探测',
    'round_stale': '探测已停摆，本轮之前',
    'no_record': '尚无探测记录',
}
CATEGORY_TEXT = {
    'platform': '平台自身',
    'infra': '基础设施',
    'service': '业务服务',
    'host': '纳管主机',
    'app': '业务应用',
}


def _avail_window_hours():
    return int(cfg().get('AVAIL_WINDOW_HOURS', 24))


def _fmt(dt):
    return timezone.localtime(dt).strftime('%m-%d %H:%M') if dt else ''


def _iso(dt):
    return timezone.localtime(dt).strftime('%Y-%m-%d %H:%M:%S') if dt else ''


# ------------------------------------------------------------------ 逐节点统计

def availability_map():
    """近窗内每个 node_key 的三态计数与可用率。unknown 不进分母。"""
    since = timezone.now() - timedelta(hours=_avail_window_hours())
    out = {}
    rows = (ProbeResult.objects.filter(checked_at__gte=since)
            .values('node_key')
            .annotate(up=Count(Case(When(state='up', then=1))),
                      down=Count(Case(When(state='down', then=1))),
                      total=Count('id')))
    for r in rows:
        known = (r['up'] or 0) + (r['down'] or 0)
        out[r['node_key']] = {
            'up': r['up'] or 0, 'down': r['down'] or 0,
            # 不是 up 也不是 down 的样本一律算 unknown：状态字段只有三值，
            # 但宁可写成 total-known，也不要将来加了第四态时静默漏计。
            'unknown': r['total'] - known, 'samples': r['total'],
            # 全窗都是 unknown 时可用率是 None，不是 0，也不是 100
            'availability': round(r['up'] * 100.0 / known, 1) if known else None,
        }
    return out


def streak_map(run_ids):
    """最近若干轮里的连续离线轮数。缺轮即中断，不跨缺口接续。"""
    if not run_ids:
        return {}
    order = sorted(run_ids, reverse=True)          # 新 → 旧
    seen = {}
    for r in ProbeResult.objects.filter(run_id__in=order) \
            .values_list('run_id', 'node_key', 'state'):
        seen.setdefault(r[1], {})[r[0]] = r[2]
    out = {}
    for key, byrun in seen.items():
        n = 0
        for rid in order:
            st = byrun.get(rid)
            if st is None:
                break                              # 那轮没探这个目标：中断
            if st == 'down':
                n += 1
            elif st == 'up':
                break
            else:
                break                              # unknown 既不延续也不清洗，直接中断
        out[key] = {'down_streak': n,
                    'break_reason': '未覆盖全部回溯轮次' if len(byrun) < len(order) else ''}
    return out


# ------------------------------------------------------------------ 板级组装

def _state_of(node_key, last_states, stale, has_run, unprobed):
    """把最近一轮的结论贴到节点上。三种降级各有各的措辞，不共用"未知"。"""
    if node_key.startswith('app:') or node_key == topology.PLATFORM_KEY:
        return {'state': 'na', 'reason': '', 'reason_text': '不参与探测'}
    if stale:
        return {'state': 'unknown', 'reason': 'round_stale',
                'reason_text': REASON_TEXT['round_stale']}
    if node_key in unprobed:
        # 超出每轮上限的目标压根没被探过。它必须显式灰着出现在图上，
        # 否则"目标数超出上限"这条说明与图上的一堆绿点自相矛盾。
        return {'state': 'unknown', 'reason': 'not_probed_over_cap',
                'reason_text': REASON_TEXT['not_probed_over_cap']}
    if not has_run:
        return {'state': 'unknown', 'reason': 'no_record',
                'reason_text': REASON_TEXT['no_record']}
    got = last_states.get(node_key)
    if got is None:
        # 有轮次、但这个节点不在那一轮里（新增目标 / 撞上限被截）
        return {'state': 'unknown', 'reason': 'no_record',
                'reason_text': '最近一轮未覆盖该节点'}
    state, reason = got
    return {'state': state, 'reason': reason,
            'reason_text': REASON_TEXT.get(reason, '') if state == 'unknown' else ''}


def _carousel(nodes, run, stale, interval, notes):
    """边缘轮播：先告警、后播报。没有告警也要有内容，否则页面像坏了。"""
    items = []
    if stale:
        factor = int(cfg().get('STALE_FACTOR', 3)) * interval
        items.append({
            'level': 'bad', 'time': _fmt(run.run_at) if run else '',
            'text': ('链路探测从未跑过：请查 beat 的 lb-probe-round 是否在册、'
                     'worker 是否活着、到控制机的 SSH 是否通。' if run is None else
                     '链路探测已停摆：最近一轮在 %s，超过 %d 分钟没有新结果，'
                     '下面所有状态都不能当作当前事实。' % (_fmt(run.run_at), factor))})
    if run is not None and run.status in ('failed', 'partial'):
        items.append({'level': 'bad' if run.status == 'failed' else 'warn',
                      'time': _fmt(run.run_at),
                      'text': '本轮探测%s：%s' % ('失败' if run.status == 'failed'
                                                else '部分完成', run.error or '未记录原因')})
    downs = sorted([n for n in nodes if n['state'] == 'down'],
                   key=lambda x: -x.get('down_streak', 0))
    for n in downs[:6]:
        streak = n.get('down_streak', 0)
        items.append({'level': 'bad', 'time': n['checked_at'],
                      'text': '%s 离线%s（TCP %s:%s）' % (
                          n['name'], '，连续 %d 轮' % streak if streak >= 2 else '',
                          n['ip'], n['port'] if n['port'] is not None else '-')})
    unk = {}
    for n in nodes:
        if n['state'] == 'unknown' and n['reason']:
            unk.setdefault(n['reason'], []).append(n['name'])
    for reason, labels in sorted(unk.items(), key=lambda x: -len(x[1])):
        shown = '、'.join(labels[:3]) + ('…' if len(labels) > 3 else '')
        items.append({'level': 'warn', 'time': '',
                      'text': '无法判定 %d 个（%s）：%s'
                              % (len(labels), REASON_TEXT.get(reason, reason), shown)})
    over = [n for n in nodes if n['reason'] == 'not_probed_over_cap']
    if over:
        items.append({'level': 'warn', 'time': '',
                      'text': '目标数超出每轮上限，%d 个本轮未探测，状态显示为无法判定'
                              % len(over)})
    for note in notes[:2]:
        items.append({'level': 'info', 'time': '', 'text': note})
    if not items and run is not None:
        items.append({'level': 'info', 'time': _fmt(run.run_at),
                      'text': '本轮 %d 个目标全部在线，耗时 %d 毫秒'
                              % (run.targets_total, run.duration_ms)})
    if not items:
        items.append({'level': 'info', 'time': '',
                      'text': '还没有探测轮次：等待 beat 的下一轮，或点"立即探活"'})
    # 顺序即优先级：告警必须排在播报前面。partial 那一轮本身只是 warn，
    # 但它带来的离线明细是 bad——不排序就会出现"本轮部分完成"抢在真告警前播，
    # 而 CAROUSEL_MAX 截断时最该被看到的那条已经被挤掉了。
    rank = {'bad': 0, 'warn': 1, 'info': 2}
    items.sort(key=lambda x: rank[x['level']])       # 稳定排序：同级保持产生顺序
    return items[:CAROUSEL_MAX]


def _trend(runs):
    """最近若干轮的在线/离线/无法判定数（曲线读 ProbeRun，不碰明细大表）。"""
    return [{'time': _fmt(r['run_at']), 'up': r['up_count'], 'down': r['down_count'],
             'unknown': r['unknown_count'], 'total': r['targets_total'],
             'status': r['status'], 'duration_ms': r['duration_ms']}
            for r in reversed(runs)]


def build_board():
    """一次组装整块看板。页面与 JSON API 共用，避免两套口径。"""
    catalog, over_cap, notes = targets.build_targets()
    # 图里画的是"平台依赖的全部东西"，所以撞上限没被探的那批也要进节点——
    # 它们以"无法判定"的灰点出现。只画探得到的那半边，图会显得一片健康。
    unprobed = {t['node_key'] for t in over_cap}
    topo = topology.build(list(catalog) + list(over_cap))
    run = ProbeRun.objects.order_by('-run_at').first()
    interval = interval_min()
    stale = run is None or run.run_at < stale_limit()
    last_states = ({} if run is None else
                   {r.node_key: (r.state, r.reason)
                    for r in ProbeResult.objects.filter(run_id=run.id)})
    avail = availability_map()
    recent_ids = list(ProbeRun.objects.order_by('-run_at')
                      .values_list('id', flat=True)[:LOOKBACK_ROUNDS])
    streaks = streak_map(recent_ids)

    nodes = []
    for n in topo['nodes']:
        st = _state_of(n['key'], last_states, stale, run is not None, unprobed)
        a = avail.get(n['key'], {})
        nodes.append({
            'id': n['key'], 'name': n['label'], 'category': n['category'],
            'category_text': CATEGORY_TEXT.get(n['category'], n['category']),
            'ip': n['ip'], 'port': n['port'], 'state': st['state'],
            'reason': st['reason'], 'reason_text': st['reason_text'],
            'checked_at': _fmt(run.run_at) if (run and n['key'] in last_states) else '',
            'availability': a.get('availability'),
            'samples': a.get('samples', 0),
            'down_streak': streaks.get(n['key'], {}).get('down_streak', 0),
            # 列号由拓扑层算（沿配置声明的跳数），这里只透传：
            # 前端自己按边推层级会推出第二套口径。
            'tier': n.get('tier', 0),
            # 网段桶同理由后端划（见 topology._bucket_of），前端只按串分组折叠。
            'bucket': n.get('bucket', ''),
        })
    node_state = {x['id']: x['state'] for x in nodes}
    edges = [{'source': e['source'], 'target': e['target'], 'kind': e['kind'],
              'label': e.get('label', ''), 'confirmed': e.get('confirmed', True),
              'last_seen': e.get('last_seen', ''), 'hits': e.get('hits', 0),
              # 边的颜色跟着对端走：一端未知时不许画成"通的"
              'state': ('unknown' if node_state.get(e['target'], 'unknown') == 'unknown'
                        else node_state.get(e['target'], 'na'))}
             for e in topo['edges']]

    counts = {k: sum(1 for x in nodes if x['state'] == k)
              for k in ('up', 'down', 'unknown', 'na')}
    by_cat = {}
    for x in nodes:
        if x['category'] in ('app', 'platform'):
            continue
        b = by_cat.setdefault(x['category_text'], {'category': x['category'],
                                                   'label': x['category_text'],
                                                   'total': 0, 'up': 0, 'down': 0,
                                                   'unknown': 0})
        b['total'] += 1
        if x['state'] in ('up', 'down', 'unknown'):
            b[x['state']] += 1
    known = counts['up'] + counts['down']
    availability = round(counts['up'] * 100.0 / known, 1) if known else None

    run_rows = list(ProbeRun.objects.order_by('-run_at')
                    .values('id', 'run_at', 'status', 'targets_total', 'up_count',
                            'down_count', 'unknown_count', 'duration_ms')
                    [:TREND_ROUNDS])
    gaps = list(notes)
    # 缺口只报"少了多少、为什么少"，不在这张卡上讲道理：用户明确要求去掉成段的说明文字，
    # 但数字一个都不能省——少了披露，看的人就会把"没画"读成"没有"。
    obs = topo['stats']['observed_detail']
    if obs['scanned']:
        gaps.append('观测通信近 %d 条：画入 %d 条，%d 条因对端不是平台依赖目标未画。'
                    % (topology.OBSERVED_SCAN_LIMIT, obs['relations'], obs['unknown_peer']))
    biz = topo['stats']['business_detail']
    if biz.get('candidate'):
        gaps.append('服务登记待确认 %d 条，未画进业务归属。' % biz['candidate'])
    if run is not None and len(recent_ids) < 2:
        gaps.append('轮次不足两轮，连续离线与趋势暂无意义。')
    if over_cap:
        gaps.append('超出 MAX_TARGETS 的 %d 个目标本轮未探测，显示为无法判定。'
                    % len(over_cap))
    gaps.append('可用率窗口近 %d 小时，分母不含无法判定。' % _avail_window_hours())

    return {
        'generated_at': _iso(timezone.now()),
        'stale': stale,
        'interval_min': interval,
        'stale_after_min': int(cfg().get('STALE_FACTOR', 3)) * interval,
        'next_expected': _fmt(run.run_at + timedelta(minutes=interval)) if run else '待首轮',
        'run': None if run is None else {
            'id': run.id, 'run_at': _iso(run.run_at), 'run_at_text': _fmt(run.run_at),
            'status': run.status, 'error': run.error, 'probe_source': run.probe_source,
            'targets_total': run.targets_total, 'up': run.up_count, 'down': run.down_count,
            'unknown': run.unknown_count, 'duration_ms': run.duration_ms,
            'initiated_by': run.initiated_by, 'exec_log_id': run.exec_log_id,
        },
        'summary': {'total': len(catalog) + len(over_cap), 'nodes': len(nodes),
                    'up': counts['up'], 'down': counts['down'],
                    'unknown': counts['unknown'], 'availability': availability,
                    'by_category': sorted(by_cat.values(),
                                          key=lambda x: -x['total'])},
        'counts': counts,
        'nodes': nodes,
        'edges': edges,
        'edge_stats': topo['stats'],
        'carousel': _carousel(nodes, run, stale, interval, notes),
        'trend': _trend(run_rows),
        'notes': notes,
        'gaps': gaps,
        'window_hours': _avail_window_hours(),
    }
