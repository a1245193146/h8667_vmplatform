"""安全类指标：主机防火墙防护面、阻断尝试、病毒检出与人工复核、策略卫生、审计动作。

与安全口径分开成文的理由：这些数字会被单独抄进安全月报、报给上级网信条线。
一旦写成"检出=处置""驳回=故障"，责任比运维报表大得多，所以每条都要能回答
"这个数是从哪张表哪个状态来的"。

对齐的现有实现（报表与领导平时看到的看板必须同源、同口径）：
  firewall/serializers.py:147-165 _risk_summary  → 外部通信 / 敏感端口 / 进程未知
  firewall/serializers.py:123-135 _rules_summary → 待下发 / 临时 / 即将到期 / 待回收
  antivirus/serializers.py:18-36  _status_summary、_quarantine_summary
  antivirus/serializers.py:88-101 _collect_summary
  firewall/serializers.py:23,27   SENSITIVE_PORTS、EXPIRING_DAYS（不在这里重抄一份）

时间字段的选择是有意的：
  FirewallEvent 用业务时间 `timestamp`（models.py:32），不用入库时间 `created_at`(:45)
    —— 否则"采集晚到"会被写成"攻击晚发生"。
  AvDetection 用 `detected_at`(:43)（Defender 报的事件时间）。
  CommunicationRelation / FirewallRule 是**存量表**，没有可靠的"本期发生"时间，
    只能给截止生成时点的快照。本文件把这一点逐块写进 gaps，不假装它们有区间。
"""
from datetime import timedelta

from django.db.models import Count, F
from django.utils import timezone

from antivirus.models import AvAuditLog, AvCollectState, AvDetection
from firewall.models import (CommunicationRelation, DailyFirewallStat,
                             FirewallAuditLog, FirewallEvent, FirewallHost,
                             FirewallRule)
# _is_internal_ip 是看板自己在用的函数（除 RFC1918 外还认 settings.FW_INTERNAL_CIDRS）。
# 宁可跨模块引一个下划线开头的名字，也不在这里另写一份"内网"判定——
# firewall/services/analysis.py:25 已经重抄过一次 SENSITIVE_PORTS，两处口径迟早会分叉。
from firewall.serializers import EXPIRING_DAYS, SENSITIVE_PORTS, _is_internal_ip

from . import agg

AV_UNREVIEWED = 'pending_review'
# 采集失败的三类，逐字照抄 antivirus/serializers.py:97-98
AV_COLLECT_FAILED = ('failed', 'unreachable', 'parse_failed')
FW_STATUS_LABELS = dict(FirewallHost._meta.get_field('firewall_status').choices)
AV_STATUS_LABELS = dict(AvDetection._meta.get_field('status').choices)
RULE_RISK_LABELS = dict(FirewallRule._meta.get_field('risk_level').choices)


# --------------------------------------------------------------------------- 主机防火墙防护面
def firewall_posture(r):
    """截止生成时点有多少台机器是关着的。

    **存量快照，不是区间累计**：FirewallHost.firewall_status 不保存历史，
    所以"本期新开启了几台""本月曾关闭几台"这类问题现在答不了，本块明确不答。
    """
    enabled = FirewallHost.objects.filter(enabled=True)
    st = agg.counts_by(enabled, 'firewall_status')
    total = enabled.count()
    on = st.get('on', 0)
    partial = st.get('partial', 0)
    off = st.get('off', 0)
    unknown = st.get('unknown', 0)
    stale = (enabled.filter(last_collection_time__lt=r.start_dt).count()
             + enabled.filter(last_collection_time__isnull=True).count())
    gaps = ['本块为主机防火墙状态的截止时点快照，不回答"本期新开启/新关闭了几台"。']
    if stale:
        gaps.append('有 %d 台主机的最近采集时间早于区间起点，其状态可能已变'
                    '（看板判定陈旧用的是 1 小时）。' % stale)
    if unknown:
        gaps.append('%d 台状态未知：采集不到就是未知，不折算成"已开启"。' % unknown)
    items = [
        agg.item('fwh_enabled', '纳入管理主机', total, '台'),
        agg.item('fwh_on', '全部 Profile 已开启', on, '台'),
        agg.item('fwh_off', '已关闭', off, '台'),
        agg.item('fwh_partial', '部分开启', partial, '台',
                 'domain / private / public 中有未开启项'),
        agg.item('fwh_unknown', '状态未知', unknown, '台'),
        agg.item('fwh_cover', '防护覆盖率', agg.rate(on, total), '%',
                 '分母=纳入管理主机 %d 台' % total),
        agg.item('fwh_cover_loose', '宽松口径覆盖率', agg.rate(on + partial, total),
                 '%', '把"部分开启"也计入受保护，供对照'),
    ]
    return agg.block('firewall_posture', '主机防火墙防护面', items,
                     {'fw_host_enabled': total, 'fw_on': on, 'fw_off': off,
                      'fw_partial': partial, 'fw_unknown': unknown,
                      'fw_unprotected': off + partial,
                      'fw_stale_collect': stale},
                     gaps=gaps, available=total > 0)


# --------------------------------------------------------------------------- 阻断尝试
def blocked_attempts(r):
    """被阻断的访问尝试：条数、来源分散度、被敲的端口。

    DROP 条数**不等于攻击次数**：一条连接的重试、一次对内网多端口的扫描都会
    产生多条事件。所以同时给"独立来源 IP 数"，让读的人能分清"事件多"和"攻击者多"。
    """
    qs = FirewallEvent.objects.filter(**r.time_filter('timestamp'))
    st = agg.counts_by(qs, 'action')
    drop, allow = st.get('DROP', 0), st.get('ALLOW', 0)
    drop_qs = qs.filter(action='DROP')
    src_ips = drop_qs.exclude(src_ip='').values('src_ip').annotate(
        n=Count('id')).count()
    top_n = agg.cfg().get('TOP_N', 8)
    ports = [[int(row['dst_port']), row['n']] for row in
             drop_qs.exclude(dst_port__isnull=True)
             .values('dst_port').annotate(n=Count('id')).order_by('-n')[:top_n]]
    show_ips = agg.cfg().get('ALLOW_DETAIL_IPS', True)
    top_ips = agg.top_counts(drop_qs, 'src_ip') if show_ips else []
    gaps = [('来源 IP 明细已呈现（report.ALLOW_DETAIL_IPS 为真）；如只需数量，'
             '请在系统管理关掉该项。') if show_ips else
            '按默认策略不呈现来源/目标 IP 明细，只呈现数量与端口分布。']
    # 趋势走 beat 每天 00:30 聚合好的 DailyFirewallStat（纯 DateField，免疫
    # MySQL 时区表缺失），并与事件表核对：不一致就说明区间最后一天还没汇总。
    buckets = agg.series_from_date_field(
        r, DailyFirewallStat.objects.filter(**r.date_filter('date')), 'date',
        {'drop': 'drop_count', 'allow': 'allow_count'})
    s_drop = sum(b['values'].get('drop', 0) for b in buckets)
    if s_drop != drop:
        gaps.append('日统计表与事件表的阻断数不一致（日统计 %d / 事件表 %d），'
                    '通常是区间最后一天尚未汇总；总数以事件表为准。' % (s_drop, drop))
    if not drop:
        gaps.append('本期无阻断事件：若采集未覆盖相关主机，这应读作"未观测到"，'
                    '不能读作"没有访问发生"。')
    items = [
        agg.item('ev_drop', '阻断事件', drop, '条', '口径同看板 action=DROP'),
        agg.item('ev_allow', '放行事件', allow, '条'),
        agg.item('ev_drop_src', '独立来源 IP', src_ips, '个',
                 '与事件条数区分：多条事件可能来自同一来源'),
        agg.item('ev_drop_share', '阻断占比', agg.rate(drop, drop + allow), '%',
                 '分母=本期防火墙日志事件总数'),
        agg.item('ev_drop_per_day', '日均阻断事件',
                 round(drop / r.days, 1) if r.days else None, '条'),
    ]
    return agg.block('blocked', '网络阻断与访问尝试', items,
                     {'ev_drop': drop, 'ev_allow': allow, 'ev_drop_src': src_ips},
                     series={'daily': {'unit': '条', 'buckets': buckets,
                                       'value_labels': {'drop': '阻断',
                                                        'allow': '放行'}}},
                     top={'ports': ports, 'src_ips': top_ips},
                     gaps=gaps, available=(drop + allow) > 0)


# --------------------------------------------------------------------------- 病毒检出与复核
def detections(r):
    """Defender 检出量与**人工复核及时性**。

    不把"检出 N 个"写成"处置了 N 个"：隔离是 Defender 做的，平台的动作是发现、
    留痕、人工复核、副本留存/清理。能向上汇报的成效是复核及时率与积压量，
    不是检出条数；且检出量受采集覆盖率约束（见 metrics_ops.coverage），
    覆盖率低时"零检出"没有含义。
    """
    qs = AvDetection.objects.filter(**r.time_filter('detected_at'))
    st = agg.counts_by(qs, 'status')
    quar = agg.counts_by(qs, 'quarantine_status')
    total = agg.total(st)
    confirmed = st.get('confirmed_malicious', 0)
    false_pos = st.get('false_positive', 0)
    unreviewed = st.get(AV_UNREVIEWED, 0)
    days = int(agg.cfg().get('DISPOSE_TIMELY_DAYS', 7))
    reviewed = qs.exclude(reviewed_at__isnull=True)
    reviewed_n = reviewed.count()
    # F() + timedelta 交给数据库做 datetime 加减，逐行比时滞，
    # 不把整表拉到 Python 里循环（病毒表在现网可能有几十万行）。
    timely = reviewed.filter(
        reviewed_at__lte=F('detected_at') + timedelta(days=days)).count()
    oldest_pending = qs.filter(status=AV_UNREVIEWED).order_by('detected_at').first()
    age_days = None
    if oldest_pending:
        age_days = max(0, (r.end - timezone.localdate(oldest_pending.detected_at)).days)
    gaps = ['检出数据来自 Defender 事件日志采集，覆盖面受采集主机数限制'
            '（见"数据覆盖面"），不能外推为全网无感染。']
    if age_days is not None and age_days > days:
        gaps.append('最早的未复核事件已等待 %d 天，超过 %d 天的及时标准。'
                    % (age_days, days))
    buckets, notes = agg.series_from_datetime(r, qs, 'detected_at',
                                              group_field='status')
    gaps += notes
    items = [
        agg.item('av_total', '病毒检出事件', total, '条', '按检出时间归属本期'),
        agg.item('av_confirmed', '确认恶意', confirmed, '条'),
        agg.item('av_false_positive', '判定误报', false_pos, '条'),
        agg.item('av_unreviewed', '待人工复核', unreviewed, '条', '截止生成时点的积压'),
        agg.item('av_oldest_pending', '最久未复核已等', age_days, '天',
                 '按本期最早的检出事件计算'),
        agg.item('av_review_rate', '复核完成率', agg.rate(reviewed_n, total), '%',
                 '分母=本期检出 %d 条' % total),
        agg.item('av_timely_rate', '%d 天内复核率' % days,
                 agg.rate(timely, reviewed_n), '%',
                 '分母=已复核条数；按检出批次随访，含本期检出、后期才复核的'),
        agg.item('av_preserved', '样本已留存', quar.get('preserved', 0), '条',
                 '平台 UNC 副本，非 Defender 隔离区'),
        agg.item('av_unavailable', '原文件不可得', quar.get('unavailable', 0), '条',
                 'Defender 已先行处置，平台无副本'),
    ]
    return agg.block(
        'detections', '病毒检出与人工复核', items,
        {'av_total': total, 'av_confirmed': confirmed,
         'av_false_positive': false_pos, 'av_unreviewed': unreviewed,
         'av_reviewed': reviewed_n, 'av_timely': timely,
         'av_preserved': quar.get('preserved', 0),
         'av_unavailable': quar.get('unavailable', 0),
         'av_oldest_pending_days': age_days},
        series={'daily': {'unit': '条', 'buckets': buckets,
                          'value_labels': AV_STATUS_LABELS}},
        top={'threats': agg.top_counts(qs.exclude(threat_name=''), 'threat_name'),
             'severities': agg.top_counts(qs.exclude(severity=''), 'severity'),
             'hosts': _by_host(qs)},
        gaps=gaps, available=total > 0)


def _by_host(qs):
    """按主机 TOP（写法照抄 antivirus/serializers.py:39-45）。

    与看板唯一的差别：看板总拼"主机名(IP)"，这里在 ALLOW_DETAIL_IPS 为假时只留
    主机名。IP 能定位到具体机器，能不能出现在往外送的 PDF 里，该由配置决定，
    而不是由代码默认决定。
    """
    rows = (qs.values('host__hostname', 'host__ip')
            .annotate(n=Count('id')).order_by('-n')[:agg.cfg().get('TOP_N', 8)])
    out = []
    for row in rows:
        name = row['host__hostname'] or '未知主机'
        out.append(['%s(%s)' % (name, row['host__ip'])
                    if agg.cfg().get('ALLOW_DETAIL_IPS', True) else name, row['n']])
    return out


# --------------------------------------------------------------------------- 采集健康度
def collect_health(r):
    """病毒采集链是否真的在跑——安全指标的**可信度底座**。

    一台长期没采集的主机不会贡献检出事件，于是"零检出"会一路被读成"无感染"。
    本块存在的唯一目的就是把这句话挡在报表里。
    """
    qs = AvCollectState.objects.all()
    tracked = qs.count()
    failed = qs.filter(last_status__in=AV_COLLECT_FAILED).count()
    never = qs.filter(last_collect_time__isnull=True).count()
    collected = qs.filter(**r.time_filter('last_collect_time')).count()
    behind = (qs.filter(last_collect_time__lt=r.start_dt).count() + never)
    gaps = []
    if tracked == 0:
        gaps.append('没有任何主机建立病毒采集水位：本期病毒检出数应读作"未采集"，'
                    '不是"零感染"。')
    elif behind:
        gaps.append('%d/%d 台的采集水位落后于区间起点，其"未检出"不代表安全。'
                    % (behind, tracked))
    items = [
        agg.item('avc_tracked', '建立采集水位主机', tracked, '台'),
        agg.item('avc_collected', '区间内有采集', collected, '台'),
        agg.item('avc_failed', '最近一次采集成失败', failed, '台',
                 'failed / unreachable / parse_failed 三类'),
        agg.item('avc_never', '从未采集', never, '台'),
        agg.item('avc_ok_rate', '采集健康率',
                 agg.rate(tracked - failed - never, tracked), '%',
                 '分母=建立水位主机数'),
    ]
    return agg.block('collect', '病毒采集健康度', items,
                     {'avc_tracked': tracked, 'avc_failed': failed,
                      'avc_never': never, 'avc_collected': collected},
                     gaps=gaps, available=tracked > 0)


# --------------------------------------------------------------------------- 策略卫生
def rule_hygiene(r):
    """规则存量的高风险、过期未回收、待下发。

    同样只是**截止生成时点的存量**。FirewallRule.created_at(models.py:84) 是采集
    入库时间，同步任务会反复重写这张表，拿它算"本期新增规则数"得到的是一个
    纯假数。本块因此不产出任何"本期新增/删除"数，删除动作去 audit_trail 看。
    """
    now = r.end_dt
    rules = FirewallRule.objects.all()
    st = agg.counts_by(rules, 'status')
    risk = agg.counts_by(rules, 'risk_level')
    total = agg.total(st)
    known = sum(v for k, v in risk.items() if k in RULE_RISK_LABELS)
    high = risk.get('high', 0)
    expiring = rules.filter(status='active', expire_at__gt=now,
                            expire_at__lte=now + timedelta(days=EXPIRING_DAYS)).count()
    overdue = rules.filter(status='active', expire_at__lt=now).count()
    temporary = rules.filter(expire_at__isnull=False).count()
    auto = rules.filter(source='auto').count()
    gaps = ['本块为存量快照，不声称"本期新增/回收了多少条规则"：规则表由采集同步'
            '反复维护，created_at 只是入库时间。',
            '到期与过期按**统计区间结束时点**判定（看板按当前时刻判定）：'
            '补出历史月份报表时两者本就该不同，不是数据错了。']
    if overdue:
        gaps.append('%d 条临时规则已过期但仍为生效中，回收任务未及时执行，'
                    '属实际存在的暴露面。' % overdue)
    if total - known:
        gaps.append('%d 条规则的风险等级不在系统枚举内，未计入高风险数。'
                    % (total - known))
    items = [
        agg.item('rule_total', '规则总数', total, '条'),
        agg.item('rule_high', '高风险规则', high, '条',
                 '非内网目标或命中敏感端口'),
        agg.item('rule_pending', '待下发', st.get('pending_deploy', 0), '条'),
        agg.item('rule_deploy_failed', '下发失败', st.get('deploy_failed', 0), '条',
                 '与策略申请的失败数同源，不重复计入故障'),
        agg.item('rule_temp', '临时规则', temporary, '条', '设定了到期时间'),
        agg.item('rule_expiring', '%d 天内到期' % EXPIRING_DAYS, expiring, '条'),
        agg.item('rule_overdue', '已过期仍生效', overdue, '条', '回收滞后'),
        agg.item('rule_recycle', '待回收', st.get('recycle_candidate', 0), '条',
                 '长期未命中或已过期'),
        agg.item('rule_auto', '自动生成', auto, '条',
                 'AUTO-ITOPS 前缀，只有这一类允许平台删除'),
    ]
    return agg.block('rules', '防火墙策略卫生', items,
                     {'rule_total': total, 'rule_high': high,
                      'rule_pending': st.get('pending_deploy', 0),
                      'rule_deploy_failed': st.get('deploy_failed', 0),
                      'rule_temporary': temporary, 'rule_expiring': expiring,
                      'rule_overdue': overdue,
                      'rule_recycle': st.get('recycle_candidate', 0),
                      'rule_auto': auto},
                     gaps=gaps, available=total > 0)


# --------------------------------------------------------------------------- 对外通信暴露面
def exposure(r):
    """对外通信暴露面。CommunicationRelation 是"观测到的连接关系"，不是配置。

    risk_level 在该模型上**没有 choices**（firewall/models.py:176），值由
    firewall/services/analysis.py:69-81 写入。所以只拿它做呈现，认不出的值剔除并
    回报，绝不 `filter(risk_level='high')` 之后当成一个硬指标去扣分。
    """
    qs = CommunicationRelation.objects.filter(**r.time_filter('last_seen'))
    total = qs.count()
    # 看板 _risk_summary 数的是"目标为外部的**关系条数**"（它遍历每一行、不去重），
    # 报表若只给一个自认为更合理的"去重地址数"，同一个指标就在两个页面上变成了
    # 两个数。这里两个都算：rel 口径与看板逐字一致，ip 口径是补充说明。
    # 注意 _is_internal_ip 用的是 ipaddress 的 is_private，它把 198.51.100.0/24、
    # 203.0.113.0/24 这类"文档保留段"也算私网：造测试数据时用这些段会数出 0 个外联，
    # 那不是 bug，是 Python 标准库的语义。真要把这类段判为外部，
    # 应在 settings.FW_INTERNAL_CIDRS 的相反方向上加白名单，而不是改报表。
    external_rel = 0
    seen = set()
    for ip in qs.values_list('remote_ip', flat=True):
        if not ip or _is_internal_ip(ip):
            continue
        external_rel += 1
        seen.add(ip)
    external_ip = len(seen)
    sens_qs = qs.filter(remote_port__in=SENSITIVE_PORTS)
    sensitive = sens_qs.count()
    unknown_app = qs.filter(process_name='').count()
    ports = [[int(row['remote_port']), row['n']] for row in
             sens_qs.exclude(remote_port__isnull=True)
             .values('remote_port').annotate(n=Count('id')).order_by('-n')]
    gaps = ['通信关系由防火墙日志按（主机,程序,协议,远端地址,端口,方向）去重聚合，'
            '条数是"关系数"不是"访问次数"。']
    if unknown_app:
        gaps.append('%d 条通信关系无法关联到进程名，暴露面归属不明。' % unknown_app)
    items = [
        agg.item('comm_total', '观测到的通信关系', total, '条'),
        agg.item('comm_external', '外联外部的关系条数', external_rel, '条',
                 '口径与看板 risk.external_comms 逐字一致（不去重）'),
        agg.item('comm_external_ip', '涉及的外部地址', external_ip, '个',
                 '上一条按去重地址重新数一遍，用于判断"多个关系是否指向同一地址"'),
        agg.item('comm_sensitive', '命中敏感端口', sensitive, '条',
                 '端口集同看板：%s' % ', '.join(str(p) for p in sorted(SENSITIVE_PORTS))),
        agg.item('comm_unknown_app', '进程名未知', unknown_app, '条'),
    ]
    return agg.block('exposure', '对外通信暴露面', items,
                     {'comm_total': total, 'comm_external': external_rel,
                      'comm_external_ip': external_ip,
                      'comm_sensitive': sensitive, 'comm_unknown_app': unknown_app},
                     top={'sensitive_ports': ports},
                     gaps=gaps, available=total > 0)


# --------------------------------------------------------------------------- 人工操作审计
def audit_trail(r):
    """本期批准/驳回/删除/恢复了多少次，其中多少次失败。

    向上汇报最容易被追问的是"你们动了什么、有没有留证据"，所以审计单列一块。
    action 取值由代码写死（firewall/models.py:151、antivirus/models.py:129），
    不是用户输入，可按已知集合取数；认不出的动作只计入总数，不作扣分依据。
    """
    fa = FirewallAuditLog.objects.filter(**r.time_filter('created_at'))
    aa = AvAuditLog.objects.filter(**r.time_filter('created_at'))
    fa_n, aa_n = fa.count(), aa.count()
    total = fa_n + aa_n
    failed = fa.filter(result='failed').count() + aa.filter(result='failed').count()
    deleted = fa.filter(action='delete_rule').count()
    approved = fa.filter(action='approve').count()
    rejected = fa.filter(action='reject').count()
    collected = fa.filter(action='collect').count()
    restored = aa.filter(action='restore').count()
    cleaned = aa.filter(action='cleanup').count()
    gaps = []
    if agg.cfg().get('ALLOW_APPLICANT_NAMES', False):
        actors = agg.top_counts(fa, 'username')
    else:
        actors = []
        gaps.append('审计榜默认不呈现操作人姓名（report.ALLOW_APPLICANT_NAMES）。')
    if restored:
        gaps.append('本期有 %d 次"恢复隔离样本"，属需要人工判断的高风险动作，'
                    '建议逐条核查留痕。' % restored)
    items = [
        agg.item('audit_total', '安全类操作留痕', total, '次'),
        agg.item('audit_fw', '防火墙模块', fa_n, '次'),
        agg.item('audit_av', '病毒模块', aa_n, '次'),
        agg.item('audit_failed', '操作失败', failed, '次',
                 'result=failed，计入稳定性 F 系列'),
        agg.item('act_approved', '批准策略', approved, '次'),
        agg.item('act_rejected', '驳回策略', rejected, '次', '不计入故障'),
        agg.item('act_deleted', '删除规则', deleted, '次',
                 '只允许 AUTO-ITOPS 前缀规则'),
        agg.item('act_restored', '恢复样本', restored, '次'),
        agg.item('act_cleaned', '清理副本', cleaned, '次'),
        agg.item('act_collect', '采集动作', collected, '次'),
    ]
    return agg.block('audit', '安全操作审计', items,
                    {'audit_total': total, 'audit_failed': failed,
                     'rule_deleted': deleted, 'act_approved': approved,
                     'act_rejected': rejected, 'av_restored': restored,
                     'av_cleaned': cleaned},
                    top={'actors': actors}, gaps=gaps, available=total > 0)


BUILDERS = (firewall_posture, blocked_attempts, detections, collect_health,
            rule_hygiene, exposure, audit_trail)


def build(r):
    """安全类全部块 → {blocks, numbers, gaps}（合并规则见 agg.merge）。"""
    return agg.run_builders(BUILDERS, r)
