"""安全类指标：病毒检出与人工复核、采集健康度、安全操作审计。

与安全口径分开成文的理由：这些数字会被单独抄进安全月报、报给上级网信条线。
一旦写成"检出=处置""驳回=故障"，责任比运维报表大得多，所以每条都要能回答
"这个数是从哪张表哪个状态来的"。

对齐的现有实现（报表与领导平时看到的看板必须同源、同口径）：
  antivirus/serializers.py:18-36  _status_summary、_quarantine_summary
  antivirus/serializers.py:88-101 _collect_summary

2026-12 口径变更：防火墙管理模块下线，原"主机防火墙防护面 / 网络阻断 / 防火墙策略卫生 /
对外通信暴露面"四块随之删除，审计块只统计病毒模块。防火墙的 6 张业务表按运维决定
暂留库中，但不再被任何报表读取。

时间字段的选择是有意的：
  AvDetection 用 `detected_at`(:43)（Defender 报的事件时间）。
  AvCollectState 是**存量表**，没有可靠的"本期发生"时间，只能给截止生成时点的快照。
"""
from datetime import timedelta

from django.db.models import Count, F
from django.utils import timezone

from antivirus.models import AvAuditLog, AvCollectState, AvDetection

from . import agg

AV_UNREVIEWED = 'pending_review'
# 采集失败的三类，逐字照抄 antivirus/serializers.py:97-98
AV_COLLECT_FAILED = ('failed', 'unreachable', 'parse_failed')
AV_STATUS_LABELS = dict(AvDetection._meta.get_field('status').choices)


# --------------------------------------------------------------------------- 病毒检出与复核
def detections(r):
    """检出量与**人工复核及时性**。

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
    # 确认恶意、但原文件已不可得（Defender 先行处置、平台没留下副本）的条数：
    # 这些样本事后无法做同源分析与取证，是"证据断档"而不是"处置完成"。
    confirmed_unavailable = qs.filter(
        status='confirmed_malicious', quarantine_status='unavailable').count()
    gaps = ['检出数据来自 Defender 事件日志采集，覆盖面受采集主机数限制'
            '（见"数据覆盖面"），不能外推为全网无感染。']
    if age_days is not None and age_days > days:
        gaps.append('最早的未复核事件已等待 %d 天，超过 %d 天的及时标准。'
                    % (age_days, days))
    if confirmed_unavailable:
        gaps.append('%d 条已确认恶意的检出原文件不可得（Defender 已先行处置、平台无副本），'
                    '无法再做样本分析与同源排查。' % confirmed_unavailable)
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
         'av_confirmed_unavailable': confirmed_unavailable,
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


# --------------------------------------------------------------------------- 人工操作审计
def audit_trail(r):
    """本期留存/恢复/清理/复核了多少次，其中多少次失败。

    向上汇报最容易被追问的是"你们动了什么、有没有留证据"，所以审计单列一块。
    action 取值由代码写死（antivirus/models.py:129），不是用户输入，
    可按已知集合取数；认不出的动作只计入总数，不作扣分依据。

    防火墙操作审计随防火墙模块下线（2026-12）不再统计；其表仍留在库里。
    """
    aa = AvAuditLog.objects.filter(**r.time_filter('created_at'))
    aa_n = aa.count()
    total = aa_n
    failed = aa.filter(result='failed').count()
    restored = aa.filter(action='restore').count()
    cleaned = aa.filter(action='cleanup').count()
    gaps = []
    if agg.cfg().get('ALLOW_APPLICANT_NAMES', False):
        actors = agg.top_counts(aa, 'username')
    else:
        actors = []
        gaps.append('审计榜默认不呈现操作人姓名（report.ALLOW_APPLICANT_NAMES）。')
    if restored:
        gaps.append('本期有 %d 次"恢复隔离样本"，属需要人工判断的高风险动作，'
                    '建议逐条核查留痕。' % restored)
    items = [
        agg.item('audit_total', '安全类操作留痕', total, '次'),
        agg.item('audit_av', '病毒模块', aa_n, '次'),
        agg.item('audit_failed', '操作失败', failed, '次',
                 'result=failed，计入稳定性 F 系列'),
        agg.item('act_restored', '恢复样本', restored, '次'),
        agg.item('act_cleaned', '清理副本', cleaned, '次'),
    ]
    return agg.block('audit', '安全操作审计', items,
                    {'audit_total': total, 'audit_failed': failed,
                     'av_restored': restored, 'av_cleaned': cleaned},
                    top={'actors': actors}, gaps=gaps, available=total > 0)


BUILDERS = (detections, collect_health, audit_trail)


def build(r):
    """安全类全部块 → {blocks, numbers, gaps}（合并规则见 agg.merge）。"""
    return agg.run_builders(BUILDERS, r)
