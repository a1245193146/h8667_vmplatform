"""报表管理视图。红线与口径都在这一份文件的注释里写死了，改动前先读它。

四条不可商量的规矩：

1. **页面永远不现算报表。** 一次生成是上百条聚合查询，挂在 GET 上等于让每一次刷新
   都占住单进程 worker（Celery -P solo）。所以 index 只读存档列，detail 只读一行 JSON，
   生成走 rp_generate → Celery，前端轮询 rp_status。
2. **PDF 只从已过闸的存档出。** rp_pdf 先看 `status=='success' and redacted`，
   不满足就直接拒绝，不进 pdf.build_pdf；pdf.build_pdf 内部还会 assert_ready 一次。
   两道门是因为"这一列没写对"和"这一行是别的入口写进来的"是两种事故。
   报表是本平台唯一的把数据搬出机器的通道，宁可拒出一份，不可能出一份带凭据的。
3. **失败也要有落点。** broker 不通时任务根本没进队，那一行会永远停在排队中，
   页面就一直转圈。所以提交失败的分支必须把行标成 failed 并把原因写进 error，
   同时把异常原文只留在日志（error 这一列会被前端渲染，见 report.run_generate 的说明）。
4. **全部视图 @sso_required。** 与 firewall/av 两个看板同口径：平台里没有细粒度授权表，
   能登录的就是被允许看这些数的人。真要收窄，改这一处装饰器就够，位置是集中的。
"""
import io
import logging
from datetime import timedelta

from django.contrib import messages
from django.db.models import Count
from django.http import FileResponse, JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from reports.models import ReportSnapshot
from reports.services import agg, pdf as pdf_svc, redact, report
from reports.services.range import Range, RangeError
from resize.sso_utils import get_sso_username, sso_required
from sysmanage.services.redact import redact_text

logger = logging.getLogger(__name__)

# 列表页与详情页都不该把 300KB 的全量 JSON 读进内存：只 defer 掉这几列。
# error 单独一档：列表页不渲染它，但状态轮询要把失败原因还给前端
# （snapshot_fields 里就有 error），把它一起 defer 等于每几秒多发一条 SELECT。
HEAVY = ('data', 'score_breakdown', 'advice', 'data_gaps')
HEAVY_LIST = HEAVY + ('error',)
DEFAULT_DAYS = 30
LIST_MAX = 50


def _today():
    return timezone.localdate()


def _defaults():
    end = _today()
    return end - timedelta(days=DEFAULT_DAYS - 1), end


@sso_required
def index(request):
    """报表管理首页：区间选择 + 历史存档列表。零聚合查询。"""
    d_start, d_end = _defaults()
    rows = list(ReportSnapshot.objects.defer(*HEAVY_LIST).order_by('-id')[:LIST_MAX])
    # 四个状态各一个计数（缺项补 0），模板里就不必用 add/default 拼加法：
    # 那种拼法一旦哪个 key 不存在，过滤器链会安静地给出空字符串，页面上少个数字没人发现。
    raw = {d['status']: d['c'] for d in
           ReportSnapshot.objects.values('status').annotate(c=Count('id'))}
    counts = {k: raw.get(k, 0) for k in ('pending', 'running', 'success', 'failed')}
    counts['in_progress'] = counts['pending'] + counts['running']
    counts['total'] = sum(counts[k] for k in ('pending', 'running', 'success', 'failed'))
    return render(request, 'reports/report_index.html', {
        'rows': rows,
        'total': counts['total'],
        'counts': counts,
        'default_start': d_start.isoformat(),
        'default_end': d_end.isoformat(),
        'max_days': int(agg.cfg().get('MAX_DAYS', 370)),
        'quick': [(7, '近 7 天'), (30, '近 30 天'), (90, '近 90 天')],
    })


@sso_required
@require_POST
def generate(request):
    """投递一次报表生成。同区间已有定稿存档时默认直接给那份，除非勾了强制重算。

    为什么默认复用而不是重算：同一区间两次算出来的数字不一样（采集在继续长），
    领导手上就会同时存在两份对不上的 PDF。要重算必须是明确动作，
    而且新存档会带着"与前一份数据一致/不一致"的指纹提示（见 report.py）。
    """
    who = (get_sso_username(request) or 'unknown')[:100]
    start = request.POST.get('start') or ''
    end = request.POST.get('end') or ''
    force = request.POST.get('force') in ('on', 'true', '1', '是')
    try:
        r = Range.build(start, end)
    except RangeError as exc:
        messages.error(request, '区间不合法：%s' % exc)
        return redirect('rp_index')

    if not force:
        exist = report.find_success(r.start, r.end)
        if exist is not None:
            messages.info(
                request,
                '#%d 已经是这个区间的定稿报表（%s 于 %s 生成，得分 %s）。'
                '同一区间重复生成会因为"数据一直在长"而得到不同的数字，'
                '所以默认直接打开已有那份。'
                '确实要重算（例如刚补齐了采集），勾上"强制重新生成"再来一次。'
                % (exist.pk, exist.generated_by or '—',
                   timezone.localtime(exist.created_at).strftime('%Y-%m-%d %H:%M'),
                   exist.risk_score if exist.risk_score is not None else '未评'))
            return redirect('rp_detail', exist.pk)

    snap = report.create_pending(r.start, r.end, who)
    try:
        from reports.tasks import generate_report_task
        generate_report_task.delay(snap.pk)
    except Exception as exc:
        # 没进队就永远不会有 worker 来更新这一行：必须在这里落地，否则页面一直转圈。
        snap.status = 'failed'
        snap.error = '任务提交失败（Celery broker 或 worker 不可达）。完整原因见服务端日志。'
        snap.finished_at = timezone.now()
        snap.save(update_fields=['status', 'error', 'finished_at'])
        logger.exception('报表 #%s 任务提交失败', snap.pk)
        # 提示里带上异常原文是为了让人一眼看出是 broker 还是 worker，但 broker 的异常消息
        # 常带连接串（redis://:口令@host），所以走留痕那套打码，而不是原样贴到页面上。
        messages.error(request, '报表任务提交失败：%s。已记为失败存档（#%d），'
                                '请确认 Celery worker 与 Redis 在运行后重试。'
                                % (redact_text(str(exc), long_b64=False)[:200], snap.pk))
        return redirect('rp_detail', snap.pk)
    # 成功提示放在 try 之外（同链路看板那条规矩）：写提示本身出错不算提交失败
    messages.success(request, '报表 #%d 已排队（区间 %s ~ %s，%d 天，触发人 %s）。'
                              '生成过程几十秒，页面会自动跟进状态。'
                              % (snap.pk, r.start, r.end, r.days, who))
    return redirect('rp_detail', snap.pk)


@sso_required
def detail(request, pk):
    """一份报表的详情页。未定稿的行也渲染：页面要靠轮询把状态追出来。"""
    snap = ReportSnapshot.objects.filter(pk=pk).first()
    if snap is None:
        messages.error(request, '报表 #%s 不存在（可能已被清理）' % pk)
        return redirect('rp_index')
    ready = snap.status == 'success' and bool(snap.data)
    payload = report.payload_of(snap) if ready else None
    ctx = {'snap': snap, 'meta': report.snapshot_fields(snap), 'payload': payload,
           'ready': ready, 'charts': report.chart_blob(payload) if ready else {},
           'level_class': {'excellent': 'ok', 'good': 'ok', 'fair': 'warn',
                           'poor': 'bad'}.get(snap.risk_level, 'warn')}
    return render(request, 'reports/report_detail.html', ctx)


@sso_required
def status(request, pk):
    """状态轮询。只回元信息列，绝不回 data——那是几百 KB，而且每几秒回一次。"""
    snap = ReportSnapshot.objects.defer(*HEAVY).filter(pk=pk).first()
    if snap is None:
        resp = JsonResponse({'ok': False, 'error': '报表 #%s 不存在' % pk}, status=404)
    else:
        resp = JsonResponse({'ok': True, 'snapshot': report.snapshot_fields(snap)})
    # 与看板 JSON 同一句理由：这里的 error/status_label 里有异常原文与人工登记的名字，
    # JSON 不转义尖括号，靠 nosniff 明确"别把它当 HTML 猜"。
    resp['X-Content-Type-Options'] = 'nosniff'
    resp['Cache-Control'] = 'no-store'
    return resp


@sso_required
def pdf(request, pk):
    """导出 PDF。两道门：这一行必须是已定稿且 redacted 为真，pdf 层再过一次 assert_ready。"""
    snap = ReportSnapshot.objects.filter(pk=pk).first()
    if snap is None:
        messages.error(request, '报表 #%s 不存在' % pk)
        return redirect('rp_index')
    if snap.status != 'success' or not snap.redacted:
        # 这一句是整条出件路上唯一面向用户的"为什么不能导"，要说得能照着做
        messages.error(
            request,
            '报表 #%d 当前状态是「%s」，未通过脱敏闸（redacted=%s），拒绝出 PDF。'
            '请等它生成完成；若它已经失败，先看详情页的失败原因，'
            '修好后用"强制重新生成"重出一份。'
            % (snap.pk, dict(ReportSnapshot.STATUS_CHOICES).get(snap.status, snap.status),
               snap.redacted))
        return redirect('rp_detail', snap.pk)
    try:
        data, meta = pdf_svc.build_pdf(snap)
    except pdf_svc.PdfFontError as exc:
        messages.error(request, 'PDF 中文字体注册失败：%s。放一份 msyh.ttc/simhei.ttf 到服务器，'
                                '或设环境变量 VMP_RPT_FONT_PATH 指向一个中文 TTF。' % exc)
        return redirect('rp_detail', snap.pk)
    except redact.ReportLeakError as exc:
        logger.error('报表 #%s 出 PDF 时被脱敏闸拦下：%s', snap.pk, exc)
        messages.error(request, '这份存档的内容不像已过闸（%s），已拒绝出件并记录本次尝试。'
                                % exc)
        return redirect('rp_detail', snap.pk)
    except Exception as exc:
        logger.exception('报表 #%s 出 PDF 失败', snap.pk)
        messages.error(request, 'PDF 生成失败：%s: %s'
                                % (type(exc).__name__,
                                   redact_text(str(exc), long_b64=False)[:200]))
        return redirect('rp_detail', snap.pk)
    if meta.get('font_warning'):
        messages.warning(request, '本次导出的中文字体是内置引用（不随文件嵌入）：'
                                  '打开这份 PDF 的机器若没装中文字体可能显示方块。'
                                  'PDF 第一页已印明同样内容。')
    name = '系统运行报表_%s~%s_#%d.pdf' % (snap.period_start.strftime('%Y%m%d'),
                                          snap.period_end.strftime('%Y%m%d'), snap.pk)
    resp = FileResponse(io.BytesIO(data), as_attachment=True, filename=name,
                        content_type='application/pdf')
    resp['X-Content-Type-Options'] = 'nosniff'
    return resp


@sso_required
def preview(request, pk):
    """浏览器打印页（不出 PDF 文件的那条路）：渲染的是**同一个模板**，同一行存档。

    刻意不另写一份 report_print.html：两份模板迟早会分叉，分叉的结果就是
    "网页一套数、纸质一套数"——而这条路的定位恰恰是给那些
    装不了中文字体、或者只想在屏幕上看一眼的场合，数字必须和 PDF 完全同源。
    print_mode 只做两件事：收起按钮行、加载完自动调起打印。
    """
    snap = ReportSnapshot.objects.filter(pk=pk).first()
    if snap is None or snap.status != 'success' or not snap.redacted:
        messages.error(request, '只有已定稿且已通过脱敏闸的报表才能出具打印页')
        return redirect('rp_detail', pk) if snap else redirect('rp_index')
    payload = report.payload_of(snap)
    resp = render(request, 'reports/report_detail.html', {
        'snap': snap, 'meta': report.snapshot_fields(snap), 'payload': payload,
        'ready': True, 'charts': report.chart_blob(payload), 'print_mode': True,
        'level_class': {'excellent': 'ok', 'good': 'ok', 'fair': 'warn',
                        'poor': 'bad'}.get(snap.risk_level, 'warn')})
    resp['X-Content-Type-Options'] = 'nosniff'
    return resp
