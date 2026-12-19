"""报表装配：日期区间 → 三族指标 → 评分/建议/环比 → 脱敏闸 → 存档一行。

这一层存在的理由（不是"把三个函数串起来"那么轻）：

1. **同一区间必须永远算出同一份数**。所以产出落的是一行 ReportSnapshot，
   页面与 PDF 都只读这一行，不在打开时重算。采集是持续推进的，"最近 30 天"
   每次现算都不一样，领导手上两份 PDF 对不上是最伤信任的结果。
2. **三族指标的先后有依赖**：metrics_stability.faults() 要读 ops+security 合并后的
   numbers 才能把 F 系列收敛成一张表，所以顺序是 ops→security→stability，
   最后一次性 agg.merge(所有 block)。必须一次合并到位：分两次 merge 会把
   gap 文案的块标题前缀套两层（"运维成效：磁盘扩容：xxx"）。
3. **脱敏闸是出件的唯一门缝**：payload 只有在 redact.guard() 通过之后才落库，
   且 `redacted` 列与 payload 里的标记同时置真。pdf 视图拒绝渲染 redacted=False 的行。
4. **环比靠上一期的存档，不靠现算**：上一期用 Range.previous() 的对称区间去库里找
   最近一份成功存档；找不到就明写"上一期没有存档，本期不做环比"，绝不拿
   一个现算的数当"上一期"——那会让两份 PDF 的环比互相矛盾。

去重（对模型 docstring 里"不产生第二条几乎相同的存档"这条承诺的实现）：
视图在提交前按**区间**去重——同区间已有成功存档就直接跳过去，除非勾"强制重算"；
指纹（区间 + 全部 numbers 的 sha256）落在列上，详情页据此提示"与 #N 数据完全一致"。
刻意不在异步任务里"算完发现重复就把自己这行删掉"：轮询中的页面会等一个
已经消失的 ID，那种失败没人能看懂。
"""
import hashlib
import json
import logging

from django.utils import timezone

from reports.models import ReportSnapshot
from reports.services import advice as advice_svc
from reports.services import agg
from reports.services import metrics_ops
from reports.services import metrics_security
from reports.services import metrics_stability
from reports.services import redact
from reports.services import score as score_svc
from reports.services.range import Range

logger = logging.getLogger(__name__)

# 口径版本。v2（2026-12）：防火墙管理模块与受信任站点功能下线，相关指标块、
# F6、评分项与建议停用，"安全防护"维度改为考核病毒防护面。v1 与 v2 的综合得分
# 不可直接比较；compare 只比 numbers 里的同口径指标，刻意不比总分。
VERSION = 2
CALIBER_NOTE = ('口径版本 v2：防火墙管理与受信任站点功能已于 2026-12 下线，防火墙防护面、'
                '网络阻断、策略卫生、对外暴露面、策略申请等指标不再统计，'
                '本份综合得分与下线前（v1）的报表不可直接比较。')

# 评分等级（score.py 的人话）→ 模型里的枚举。'证据不足，暂不评级' 刻意不映射：
# 那表示"采集断了"，不是"系统差了"，把它塞成 poor 是让没数据去背黑锅。
GRADE_LEVEL = {'优秀': 'excellent', '良好': 'good', '一般': 'fair',
               '需重点整改': 'poor'}
LEVEL_LABEL = {'excellent': '优秀', 'good': '良好', 'fair': '一般',
               'poor': '需重点整改', '': '未评级'}

# 环比看的那几个数：都是 numbers 里已存在的键（键写错不会报错，只会永远显示"—"）。
# 上一期若是 v1 口径的存档，它有、本期没有的键不在这里；本表里的键两版都有。
COMPARE = (
    ('fault_business', '业务层故障', '次', 'low'),
    ('fault_rate', '业务动作故障率', '%', 'low'),
    ('availability', '链路可用率', '%', 'high'),
    ('resize_delivered_gb', '扩容交付容量', 'GB', 'high'),
    ('ansible_total', '自动化下发任务', '个', None),
    ('av_total', '病毒检出事件', '次', 'low'),
    ('av_unreviewed', '待人工复核检出', '件', 'low'),
    ('probe_runs_faulty', '整轮失败的探测', '轮', 'low'),
    ('exec_timeout', '控制机执行超时', '次', 'low'),
)

BLOCK_ORDER = ('disk_resize', 'domain', 'access', 'changes',
               'execution', 'analysis', 'coverage',
               'detections', 'collect', 'audit', 'faults', 'availability', 'exec')


def collect(r):
    """跑完三族指标，返回 {'blocks','numbers','gaps'}（未过脱敏闸，别直接出件）。"""
    ops = metrics_ops.build(r)
    sec = metrics_security.build(r)
    prior = dict(ops['numbers'])
    prior.update(sec['numbers'])
    stab = metrics_stability.build(r, prior)
    return agg.merge(ops['blocks'] + sec['blocks'] + stab['blocks'])


def _order_blocks(blocks):
    """按固定顺序排列数据块：报表排版与 PDF 页次都要稳定，
    否则同区间重算一次，两页内容就会互相换位置。"""
    rank = {k: i for i, k in enumerate(BLOCK_ORDER)}
    return sorted(blocks, key=lambda b: (rank.get(b['key'], len(rank)), b['key']))


def fingerprint(r, numbers):
    """区间 + 全部指标数字的 sha256。文案改动不影响指纹，数字改动一定影响。

    排序后序列化：dict 的键序在 Python 里稳定，但在 JSONField 往返之后不保证，
    而"同一份数算出两个指纹"会让去重提示形同虚设。
    """
    payload = json.dumps({'start': str(r.start), 'end': str(r.end),
                          'numbers': numbers}, sort_keys=True,
                         ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def prev_snapshot(r):
    """上一期最近一份**成功**存档；没有返回 None。"""
    p = r.previous()
    return (ReportSnapshot.objects
            .filter(period_start=p.start, period_end=p.end, status='success')
            .exclude(data={})
            .order_by('-id').first())


def compare_rows(numbers, prev, prev_label):
    """环比行。prev 为 None 时整块标不可用并说明原因，不留一排空单元格。"""
    if prev is None:
        return {'available': False, 'prev_label': prev_label, 'rows': [], 'prev_id': None,
                'reason': '对称的上一期（%s）没有成功存档的报表，本期不做环比。'
                          '环比只能拿两份都已定稿的报表比——现算的数不能当"上一期"，'
                          '否则同一个区间在两份 PDF 里会给出两个不同的环比。' % prev_label}
    pn = (prev.data or {}).get('numbers') or {}
    rows = []
    for key, label, unit, better in COMPARE:
        cur = numbers.get(key)
        before = pn.get(key)
        delta = None
        if isinstance(cur, (int, float)) and isinstance(before, (int, float)) \
                and not isinstance(cur, bool) and not isinstance(before, bool):
            delta = round(float(cur) - float(before), 1)
        rows.append({'key': key, 'label': label, 'unit': unit, 'better': better,
                     'cur': cur, 'prev': before, 'delta': delta})
    return {'available': True,
            'prev_label': '#%d %s' % (prev.pk, prev.period_label),
            'prev_id': prev.pk, 'rows': rows, 'reason': ''}


def headline(m, sc, ad, r):
    """一句话结论（进 ReportSnapshot.summary，也印在 PDF 第一页）。

    只写我们自己算出来的数与模板文案：不引用任何库里的自由文本。
    """
    n = m['numbers']
    parts = ['%s ~ %s（%d 天）' % (r.start, r.end, r.days),
             '综合得分 %s/%s，判定覆盖 %s%%，%s'
             % (sc['total'], sc['judged_max'], sc['coverage_pct'], sc['grade'])]
    if n.get('fault_business') is not None:
        parts.append('业务层动作失败 %s 次（故障率 %s%%）'
                     % (n.get('fault_business'), n.get('fault_rate')))
    if n.get('availability') is not None:
        parts.append('链路可用率 %s%%' % n['availability'])
    if n.get('resize_delivered_gb'):
        parts.append('交付扩容 %s GB' % n['resize_delivered_gb'])
    high = sum(1 for a in ad['items'] if a['sev'] == '高')
    parts.append('下一步建议 %d 条（其中高优先级 %d 条）' % (len(ad['items']), high))
    if ad['dropped']:
        parts.append('另有 %d 条较低优先级建议被截断' % ad['dropped'])
    if m['gaps']:
        parts.append('数据缺口 %d 条，见"口径说明"' % len(m['gaps']))
    return '；'.join(parts) + '。'


def assemble(r, who=''):
    """算出完整 payload（**已过脱敏闸**）。不写库。"""
    m = collect(r)
    m['blocks'] = _order_blocks(m['blocks'])
    # 口径说明进 gaps：页面与 PDF 的"口径说明"区是读者唯一会看到这句话的地方。
    m['gaps'] = list(m['gaps']) + [CALIBER_NOTE]
    sc = score_svc.build(m)
    ad = advice_svc.build(m, sc)
    p = r.previous()
    payload = {
        'version': VERSION,
        'caliber_note': CALIBER_NOTE,
        'period': {
            'start': r.start.isoformat(), 'end': r.end.isoformat(), 'days': r.days,
            'label': '%s ~ %s' % (r.start, r.end),
            'granularity': '按天' if r.days <= agg.DAY_BUCKET_LIMIT else '按月',
            'prev_start': p.start.isoformat(), 'prev_end': p.end.isoformat(),
            'prev_label': '%s ~ %s' % (p.start, p.end),
        },
        'generated_at': timezone.localtime().strftime('%Y-%m-%d %H:%M:%S'),
        'generated_by': (who or '')[:100],
        'blocks': m['blocks'], 'numbers': m['numbers'], 'gaps': m['gaps'],
        'score': sc, 'advice': ad,
        'compare': compare_rows(m['numbers'], prev_snapshot(r),
                                '%s ~ %s' % (p.start, p.end)),
        'headline': headline(m, sc, ad, r),
        'config': {'top_n': int(agg.cfg().get('TOP_N', 8)),
                   'advice_limit': int(agg.cfg().get('ADVICE_MAX', 12)),
                   'allow_detail_ips': bool(agg.cfg().get('ALLOW_DETAIL_IPS', True)),
                   'allow_applicant_names': bool(agg.cfg().get('ALLOW_APPLICANT_NAMES', False)),
                   'dispose_timely_days': int(agg.cfg().get('DISPOSE_TIMELY_DAYS', 7))},
    }
    # 闸必须在这里、在落库之前过：PDF 与页面读的是同一行存档，
    # 一旦脏数据进了库，两个出口就同时脏了，而事后清理永远比当场拒绝贵。
    redact.guard(payload)
    payload['_fingerprint'] = fingerprint(r, m['numbers'])
    return payload


def create_pending(start, end, who=''):
    """建一行 pending 存档。同区间是否已有成功存档由视图判断（提示语不一样）。"""
    r = Range.build(start, end)
    return ReportSnapshot.objects.create(
        period_start=r.start, period_end=r.end, days=r.days,
        status='pending', generated_by=(who or '')[:100])


def find_success(start, end):
    """同区间最近一份成功存档（视图用来避免重复生成）。"""
    return (ReportSnapshot.objects
            .filter(period_start=start, period_end=end, status='success')
            .order_by('-id').first())


def run_generate(snapshot_id):
    """把一个 pending 存档算完落库。Celery 任务体，返回一句人能看懂的结果。"""
    snap = ReportSnapshot.objects.filter(pk=snapshot_id).first()
    if snap is None:
        return {'skipped': True, 'reason': '报表行 #%s 已不存在' % snapshot_id}
    if snap.status not in ('pending', 'running'):
        return {'skipped': True, 'reason': '报表 #%s 已是 %s' % (snap.pk, snap.status)}
    started = timezone.now()
    snap.status = 'running'
    snap.started_at = started
    snap.error = ''
    snap.save(update_fields=['status', 'started_at', 'error'])
    try:
        r = Range.build(snap.period_start, snap.period_end)
        payload = assemble(r, snap.generated_by)
        fp = payload.pop('_fingerprint')
        same = (ReportSnapshot.objects.filter(fingerprint=fp, status='success')
                .exclude(pk=snap.pk).order_by('-id').first())
        snap.data = payload
        snap.fingerprint = fp
        snap.risk_score = int(round(payload['score']['total']))
        snap.risk_level = GRADE_LEVEL.get(payload['score']['grade'], '')
        snap.score_breakdown = payload['score']['dims']
        snap.advice = payload['advice']['items']
        snap.data_gaps = payload['gaps']
        snap.summary = payload['headline']
        snap.prev_report_id = payload['compare'].get('prev_id')
        # redacted 只有在这一刻才允许为真：guard 内部有 L3 硬断言，没过去就抛到这里，
        # 下面这几行根本不执行。
        snap.redacted = payload.get('redacted') is True
        snap.finished_at = timezone.now()
        snap.duration_ms = int((snap.finished_at - started).total_seconds() * 1000)
        snap.status = 'success'
        snap.save()
        logger.info('报表 #%s 生成完成：%s ~ %s，得分 %s，用时 %dms',
                    snap.pk, r.start, r.end, snap.risk_score, snap.duration_ms)
        return {'report_id': snap.pk, 'score': snap.risk_score,
                'duplicate_of': same.pk if same else None,
                'duration_ms': snap.duration_ms}
    except redact.ReportLeakError as exc:
        # 脱敏闸拦下：这必须是"生成失败"，绝不能退化成"存一份没打码的先看着用"。
        snap.status = 'failed'
        snap.redacted = False
        snap.error = str(exc)[:2000]
        snap.finished_at = timezone.now()
        snap.save()
        logger.error('报表 #%s 被脱敏闸拒绝出件：%s', snap.pk, exc)
        raise
    except Exception as exc:
        snap.status = 'failed'
        snap.redacted = False
        # error 这一列会被详情页原样渲染，而这里的异常来自 DB/broker——它们的消息里
        # 可能带着连接串（redis://:pass@host、Access denied for user 'x'）。
        # 报错原因是给人看的，不能成为第二条外泄路径，所以走留痕同一套打码（long_b64=False：
        # 异常消息里的长串通常是栈或 ID，抹掉就等于没线索）。
        from sysmanage.services.redact import redact_text
        snap.error = redact_text('%s: %s' % (type(exc).__name__, exc), long_b64=False)[:2000]
        snap.finished_at = timezone.now()
        snap.save()
        logger.exception('报表 #%s 生成失败', snap.pk)
        raise


def snapshot_fields(snap):
    """存档行的"运行时元信息"，只读列，绝不碰 data 那个大 JSON。

    单独抽出来是因为有两个读者：详情页（要跟 payload 一起给）和状态轮询
    （每几秒一次，把 300KB 的 data 读出来发给前端是纯粹的浪费）。
    两处共用同一个字段表，页面才不会在轮询期间显示一套字段、定稿后显示另一套。
    """
    return {
        'id': snap.pk, 'status': snap.status,
        'status_label': dict(ReportSnapshot.STATUS_CHOICES).get(snap.status, snap.status),
        'period_label': snap.period_label, 'days': snap.days,
        'generated_by': snap.generated_by,
        'created_at': timezone.localtime(snap.created_at).strftime('%Y-%m-%d %H:%M:%S')
        if snap.created_at else '',
        'finished_at': timezone.localtime(snap.finished_at).strftime('%Y-%m-%d %H:%M:%S')
        if snap.finished_at else '',
        'duration_ms': snap.duration_ms, 'error': snap.error,
        'redacted': snap.redacted,
        'risk_score': snap.risk_score, 'risk_level': snap.risk_level,
        'risk_level_label': LEVEL_LABEL.get(snap.risk_level, ''),
        'fingerprint': snap.fingerprint,
        # 导出按钮的可用性是一个事实，不是前端猜出来的：状态成功**且**已过闸
        'can_pdf': bool(snap.status == 'success' and snap.redacted),
    }


def chart_blob(payload):
    """给前端图表用的最小数据块：只有标题、桶标签和数字。

    为什么单独抽而不是把整个 payload 塞进 json_script：页面其余部分由 Django 模板
    直接渲染（这些文案是程序自己写的模板句，服务端渲染比 JS 更简单，也更不容易
    在某处忘了 textContent）。图表却必须拿到 JS 里画，那就只把画图要的字段给它——
    blob 越小，"前端顺路把 numbers 里某个不该出现的字段显示出来"这种事越不可能发生。
    """
    out = {}
    for b in payload.get('blocks') or []:
        for key, s in (b.get('series') or {}).items():
            # 键用 '-' 连接：模板里图表容器的 id 是 rp-chart-<block>-<series>，
            # 两边必须是同一个拼法，否则图静默不出现，页面上只剩一句"没有趋势数据"。
            out['%s-%s' % (b['key'], key)] = {
                'title': b['title'],
                'unit': s.get('unit', ''),
                'value_labels': s.get('value_labels') or {},
                'buckets': [{'label': x.get('label', ''), 'values': x.get('values') or {}}
                            for x in (s.get('buckets') or [])],
            }
    return out


def payload_of(snap):
    """读存档里的 payload，补上详情页要用的运行时字段（不改动落库内容）。"""
    data = dict(snap.data or {})
    data['snapshot'] = snapshot_fields(snap)
    twins = list(ReportSnapshot.objects
                 .filter(fingerprint=snap.fingerprint, status='success')
                 .exclude(pk=snap.pk).order_by('-id')[:3])
    data['duplicate_of'] = [{'id': t.pk, 'period': t.period_label} for t in twins]
    return data
