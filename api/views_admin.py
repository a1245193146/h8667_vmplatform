"""报表 + 系统管理 API（阶段三）。镜像两模块旧视图的红线：

报表：
- 页面永不现算——列表只读存档行，生成走 Celery，轮询只回元信息不回大 JSON；
- 同区间已有定稿默认复用，强制重算必须是明确动作；
- PDF/打印页直接链接旧端点（与网页同一行存档、同一套数字，天然同源）。

系统管理：
- 配置白名单内可改（凭据只写不读）；保存/恢复/清理仅管理员；
- 执行留痕是"平台发过什么"的唯一权威答案，API 只读不删。
"""
import logging
from datetime import timedelta

from django.db.models import Count
from django.utils import timezone
from rest_framework.decorators import api_view
from rest_framework.response import Response

from reports.models import ReportSnapshot
from reports.services import agg as agg_svc
from reports.services import report as report_svc
from reports.services.range import Range, RangeError
from resize.sso_utils import admin_required, get_sso_username, sso_required
from sysmanage.models import ConfigAuditLog, ExecLog
from sysmanage.services import config as cfg

logger = logging.getLogger(__name__)


def _fmt(dt):
    return timezone.localtime(dt).strftime('%Y-%m-%d %H:%M:%S') if dt else ''


# ---------------------------------------------------------------- 报表

@api_view(['GET'])
@sso_required
def reports_list(request):
    """存档列表 + 状态计数（零聚合大查询，defer 大字段）。"""
    heavy = ('data', 'score_breakdown', 'advice', 'data_gaps', 'error')
    rows = [{
        'id': r.pk, 'status': r.status,
        'status_label': dict(ReportSnapshot.STATUS_CHOICES).get(r.status, r.status),
        'period_label': r.period_label, 'days': r.days,
        'generated_by': r.generated_by or '',
        'created_at': _fmt(r.created_at), 'finished_at': _fmt(r.finished_at),
        'risk_score': r.risk_score,
        'risk_level_label': report_svc.LEVEL_LABEL.get(r.risk_level, ''),
        'can_pdf': bool(r.status == 'success' and r.redacted),
    } for r in ReportSnapshot.objects.defer(*heavy).order_by('-id')[:50]]
    raw = {d['status']: d['c'] for d in
           ReportSnapshot.objects.values('status').annotate(c=Count('id'))}
    return Response({'ok': True, 'data': {
        'items': rows,
        'counts': {k: raw.get(k, 0) for k in ('pending', 'running', 'success', 'failed')},
        'max_days': int(agg_svc.cfg().get('MAX_DAYS', 370)),
    }})


@api_view(['POST'])
@sso_required
def reports_generate(request):
    """投递一次生成。同区间有定稿默认复用（复用时直接把那份的 id 返回）。"""
    data = request.data if hasattr(request, 'data') else {}
    who = (get_sso_username(request) or 'unknown')[:100]
    force = bool(data.get('force'))
    try:
        r = Range.build(str(data.get('start') or ''), str(data.get('end') or ''))
    except RangeError as exc:
        return Response({'ok': False, 'error': '区间不合法：%s' % exc}, status=400)

    if not force:
        exist = report_svc.find_success(r.start, r.end)
        if exist is not None:
            return Response({'ok': True, 'data': {
                'id': exist.pk, 'reused': True,
                'message': '#%d 已经是这个区间的定稿报表，直接打开。要重算请勾"强制重新生成"。' % exist.pk}})

    snap = report_svc.create_pending(r.start, r.end, who)
    try:
        from reports.tasks import generate_report_task
        generate_report_task.delay(snap.pk)
    except Exception:
        snap.status = 'failed'
        snap.error = '任务提交失败（Celery broker 或 worker 不可达）。完整原因见服务端日志。'
        snap.finished_at = timezone.now()
        snap.save(update_fields=['status', 'error', 'finished_at'])
        logger.exception('报表 #%s 任务提交失败', snap.pk)
        return Response({'ok': False, 'error': '报表任务提交失败，已记为失败存档（#%d）' % snap.pk,
                         'id': snap.pk}, status=502)
    return Response({'ok': True, 'data': {
        'id': snap.pk, 'reused': False,
        'message': '报表 #%d 已排队（%d 天），生成几十秒，详情页会自动跟进。' % (snap.pk, r.days)}})


@api_view(['GET'])
@sso_required
def reports_status(request, pk):
    """轮询：只回元信息列（snapshot_fields），绝不回 data 大 JSON。"""
    snap = ReportSnapshot.objects.defer('data', 'score_breakdown', 'advice',
                                        'data_gaps').filter(pk=pk).first()
    if snap is None:
        return Response({'ok': False, 'error': '报表 #%s 不存在' % pk}, status=404)
    return Response({'ok': True, 'data': report_svc.snapshot_fields(snap)})


@api_view(['GET'])
@sso_required
def reports_detail(request, pk):
    """详情：payload 一次给全（score/blocks/advice/data_gaps + 运行时字段）。

    SPA 渲染摘要（评分 + 各块 KPI + 趋势图），完整六节版式继续由旧打印页
    承担（同一行存档同一套数），避免重写 300 行模板引入第二套口径。
    """
    snap = ReportSnapshot.objects.filter(pk=pk).first()
    if snap is None:
        return Response({'ok': False, 'error': '报表 #%s 不存在' % pk}, status=404)
    ready = snap.status == 'success' and bool(snap.data)
    payload = report_svc.payload_of(snap) if ready else None
    charts = report_svc.chart_blob(payload) if ready else {}
    return Response({'ok': True, 'data': {
        'ready': ready,
        'snapshot': report_svc.snapshot_fields(snap),
        'payload': payload,
        'charts': charts,
        # 打印页/ PDF 直接走旧端点（同源数字），SPA 只给链接
        'print_url': f'/reports/{pk}/print/',
        'pdf_url': f'/reports/{pk}/pdf/',
    }})


# ---------------------------------------------------------------- 系统管理：执行留痕

@api_view(['GET'])
@sso_required
def execlogs_list(request):
    qs = ExecLog.objects.all()
    f_module = (request.GET.get('module') or '').strip()
    f_kind = (request.GET.get('kind') or '').strip()
    f_status = (request.GET.get('status') or '').strip()
    f_q = (request.GET.get('q') or '').strip()
    if f_module:
        qs = qs.filter(module=f_module)
    if f_kind:
        qs = qs.filter(kind=f_kind)
    if f_status == 'not_success':
        qs = qs.exclude(status='success')
    elif f_status:
        qs = qs.filter(status=f_status)
    if f_q:
        qs = qs.filter(command__icontains=f_q)
    qs = qs.order_by('-id')
    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_no = 1
    page_size = 20
    total = qs.count()
    rows = [{
        'id': r.pk, 'module': r.module, 'kind': r.kind,
        'kind_display': r.get_kind_display(),
        'status': r.status, 'status_display': r.get_status_display(),
        'target': r.target or '', 'command': (r.command or '')[:200],
        'created_at': _fmt(r.created_at),
    } for r in qs[(page_no - 1) * page_size: page_no * page_size]]
    return Response({'ok': True, 'data': {
        'items': rows, 'total': total, 'page': page_no, 'page_size': page_size,
        'modules': sorted(set(ExecLog.objects.values_list('module', flat=True).distinct())),
        'kinds': list(ExecLog.KINDS), 'statuses': list(ExecLog.STATUSES),
    }})


@api_view(['GET'])
@sso_required
def execlog_detail(request, pk):
    row = ExecLog.objects.filter(pk=pk).first()
    if row is None:
        return Response({'ok': False, 'error': '留痕不存在'}, status=404)
    task = None
    if row.task_ref:
        try:
            from firewall.models import AnsibleTaskRecord
            t = AnsibleTaskRecord.objects.filter(task_ref=row.task_ref).first()
            if t:
                task = {'task_ref': t.task_ref, 'playbook': t.playbook,
                        'status': t.status, 'created_at': _fmt(t.created_at)}
        except Exception:
            task = None
    return Response({'ok': True, 'data': {
        'row': {
            'id': row.pk, 'module': row.module, 'kind': row.kind,
            'kind_display': row.get_kind_display(),
            'status': row.status, 'status_display': row.get_status_display(),
            'target': row.target or '', 'command': row.command or '',
            'stdout': row.stdout or '', 'stderr_tail': row.stderr_tail or '',
            'stdout_bytes': row.stdout_bytes,
            'truncated': bool(row.truncated),
            'rc': row.rc, 'duration_ms': row.duration_ms,
            'task_ref': row.task_ref or '', 'created_at': _fmt(row.created_at),
        },
        'task': task,
    }})


@api_view(['POST'])
@admin_required
def execlog_purge(request):
    from sysmanage.services import execlog
    keep = cfg.effective('SYS_EXECLOG_KEEP_DAYS') or 90
    keep_probe = cfg.effective('SYS_EXECLOG_PROBE_KEEP_DAYS') or 7
    try:
        deleted = execlog.purge(keep_days_shell=keep, keep_days_probe=keep_probe)
    except Exception as exc:
        logger.exception('手动清理执行留痕失败')
        return Response({'ok': False, 'error': '清理失败：%s: %s' % (type(exc).__name__, exc)}, status=500)
    total = sum(deleted.values())
    return Response({'ok': True, 'data': {
        'message': '已清理 %d 条留痕（探活保留 %d 天，其余 %d 天）。本次清理已写入留痕。'
                   % (total, keep_probe, keep)}})


# ---------------------------------------------------------------- 系统管理：配置

@api_view(['GET'])
@sso_required
def config_list(request):
    """配置页数据：分组白名单项 + 已覆盖数。凭据类只有掩码，永无明文。"""
    from sysmanage.models import SysConfig
    try:
        groups = cfg.items_for_page()
        db_ok, db_error = True, ''
    except Exception as exc:
        groups, db_ok, db_error = [], False, '%s: %s' % (type(exc).__name__, exc)
    return Response({'ok': True, 'data': {
        'groups': groups, 'db_ok': db_ok, 'db_error': db_error,
        'overridden': SysConfig.objects.exclude(value=None).count() if db_ok else 0,
        'total_editable': len(cfg.EDITABLE),
    }})


@api_view(['POST'])
@admin_required
def config_save(request):
    data = request.data if hasattr(request, 'data') else {}
    key = str(data.get('key') or '').strip()
    raw = data.get('value')
    ok, msg = cfg.set_value(key, raw, get_sso_username(request) or 'unknown')
    if not ok:
        logger.warning('配置保存被拒绝 %s（SPA）: %s', key, msg)
        return Response({'ok': False, 'error': msg}, status=400)
    return Response({'ok': True, 'data': {'message': msg}})


@api_view(['POST'])
@admin_required
def config_reset(request):
    data = request.data if hasattr(request, 'data') else {}
    key = str(data.get('key') or '').strip()
    ok, msg = cfg.reset_value(key, get_sso_username(request) or 'unknown')
    if not ok:
        return Response({'ok': False, 'error': msg}, status=400)
    return Response({'ok': True, 'data': {'message': msg}})


@api_view(['GET'])
@sso_required
def config_audit(request):
    qs = ConfigAuditLog.objects.all()
    f_key = (request.GET.get('key') or '').strip()
    f_user = (request.GET.get('username') or '').strip()
    if f_key:
        qs = qs.filter(key__icontains=f_key)
    if f_user:
        qs = qs.filter(username__icontains=f_user)
    qs = qs.order_by('-id')
    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_no = 1
    page_size = 20
    total = qs.count()
    rows = [{
        'id': r.pk, 'username': r.username, 'action': r.action,
        'key': r.key, 'result': r.result, 'detail': (r.detail or '')[:200],
        'created_at': _fmt(r.created_at),
    } for r in qs[(page_no - 1) * page_size: page_size * page_size]]
    return Response({'ok': True, 'data': {
        'items': rows, 'total': total, 'page': page_no, 'page_size': page_size}})
