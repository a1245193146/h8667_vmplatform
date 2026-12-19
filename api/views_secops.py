"""杀毒 API（阶段三）。镜像 antivirus 旧视图：

- 看板载荷直接复用 build_dashboard_data（页面与 JSON 同源的老规矩）；
- 留存/恢复/清理/复核仍仅管理员；
- 页面读库绝不实时调 Ansible；"立即采集"只提交 Celery 任务。

本文件原先还承载防火墙接口；防火墙管理模块已于 2026-12 下线，那部分连同主机资产
接口一起删除，主机资产的维护入口移到 api/views_hosts.py（系统管理 → 主机清单）。
"""
import logging

from django.utils import timezone
from rest_framework.decorators import api_view
from rest_framework.response import Response

from api.views import page_data
from antivirus.models import AvAuditLog, AvDetection
from antivirus.serializers import build_dashboard_data as av_dashboard
from resize.sso_utils import admin_required, get_sso_username, sso_required

logger = logging.getLogger(__name__)


def _fmt(dt):
    return timezone.localtime(dt).strftime('%Y-%m-%d %H:%M:%S') if dt else ''


# ---------------------------------------------------------------- 杀毒：看板
@api_view(['GET'])
@sso_required
def antivirus_dashboard(request):
    return Response({'ok': True, 'data': av_dashboard()})


def _detection_row(d, full=False):
    row = {
        'id': d.id, 'host_id': d.host_id,
        'host_name': d.host.hostname, 'host_ip': d.host.ip,
        'detected_at': _fmt(d.detected_at),
        'threat_name': d.threat_name or '',
        'severity': d.severity or '',
        'file_name': d.file_name or '',
        'original_path': d.original_path or '',
        'action_taken': d.action_taken or '',
        'action_taken_display': getattr(d, 'action_taken_display', '') or d.action_taken or '',
        'quarantine_status': d.quarantine_status,
        'quarantine_status_display': getattr(d, 'quarantine_status_display',
                                             d.quarantine_status),
        'status': d.status,
        'status_display': getattr(d, 'status_display', d.status),
    }
    if full:
        row.update({
            'category': d.category or '',
            'resource_path': d.resource_path or '',
            'sha256': d.sha256 or '',
            'quarantine_path': d.quarantine_path or '',
            'process_name': getattr(d, 'process_name', '') or '',
            'file_size': getattr(d, 'file_size', None),
        })
    return row


@api_view(['GET'])
@sso_required
def antivirus_detections(request):
    qs = AvDetection.objects.select_related('host')
    status = (request.GET.get('status') or '').strip()
    qstatus = (request.GET.get('quarantine_status') or '').strip()
    q = (request.GET.get('q') or '').strip()
    if status:
        qs = qs.filter(status=status)
    if qstatus:
        qs = qs.filter(quarantine_status=qstatus)
    if q:
        from django.db.models import Q
        qs = qs.filter(Q(file_name__icontains=q) | Q(original_path__icontains=q)
                       | Q(threat_name__icontains=q) | Q(sha256__icontains=q)
                       | Q(host__hostname__icontains=q) | Q(host__ip__icontains=q))
    qs = qs.order_by('-detected_at')
    return Response({'ok': True, 'data': page_data(qs, request, _detection_row)})


@api_view(['GET'])
@sso_required
def antivirus_detection_detail(request, did):
    d = AvDetection.objects.select_related('host').filter(id=did).first()
    if d is None:
        return Response({'ok': False, 'error': '事件不存在'}, status=404)
    logs = [{
        'username': l.username, 'action': l.action,
        'old_status': l.old_status or '', 'new_status': l.new_status or '',
        'reason': l.reason or '', 'result': l.result,
        'created_at': _fmt(l.created_at),
    } for l in d.audit_logs.order_by('-created_at')[:50]]
    return Response({'ok': True, 'data': {'detection': _detection_row(d, full=True),
                                          'logs': logs}})


@api_view(['POST'])
@admin_required
def antivirus_preserve(request, did):
    d = AvDetection.objects.filter(id=did).first()
    if d is None:
        return Response({'ok': False, 'error': '事件不存在'}, status=404)
    if not d.original_path:
        return Response({'ok': False, 'error': '该事件无原始文件路径，无法留存'}, status=400)
    try:
        from antivirus.tasks.actions import preserve_quarantine_task
        preserve_quarantine_task.delay(d.id, get_sso_username(request))
    except Exception as exc:
        return Response({'ok': False, 'error': f'隔离留存任务提交失败：{exc}'}, status=502)
    return Response({'ok': True, 'data': {'message': '隔离留存任务已提交，稍后刷新查看结果'}})


@api_view(['POST'])
@admin_required
def antivirus_review(request, did):
    data = request.data if hasattr(request, 'data') else {}
    op = str(data.get('op') or '').strip()
    reason = str(data.get('reason') or '').strip()
    d = AvDetection.objects.filter(id=did).first()
    if d is None:
        return Response({'ok': False, 'error': '事件不存在'}, status=404)
    try:
        from antivirus.services import actions
        ok, msg = actions.mark_detection(d.id, op, get_sso_username(request), reason)
    except Exception as exc:
        return Response({'ok': False, 'error': f'复核操作异常：{exc}'}, status=500)
    if ok:
        return Response({'ok': True, 'data': {'message': msg}})
    return Response({'ok': False, 'error': msg}, status=400)


def _av_async_action(request, did, task_name, what, need_reason=True):
    d = AvDetection.objects.filter(id=did).first()
    if d is None:
        return None, Response({'ok': False, 'error': '事件不存在'}, status=404)
    reason = str((request.data if hasattr(request, 'data') else {}).get('reason') or '').strip()
    if need_reason and not reason:
        return None, Response({'ok': False, 'error': f'{what}必须填写原因'}, status=400)
    try:
        import antivirus.tasks.actions as actions
        getattr(actions, task_name).delay(d.id, get_sso_username(request), reason)
    except Exception as exc:
        return None, Response({'ok': False, 'error': f'{what}任务提交失败：{exc}'}, status=502)
    return reason, Response({'ok': True, 'data': {
        'message': f'{what}任务已提交，稍后刷新查看结果'}})


@api_view(['POST'])
@admin_required
def antivirus_restore(request, did):
    _, resp = _av_async_action(request, did, 'restore_file_task', '文件恢复')
    return resp


@api_view(['POST'])
@admin_required
def antivirus_cleanup(request, did):
    _, resp = _av_async_action(request, did, 'cleanup_file_task', '清理留存副本')
    return resp


@api_view(['POST'])
@sso_required
def antivirus_collect_all(request):
    try:
        from antivirus.tasks.collection import collect_all_hosts_task
        collect_all_hosts_task.delay()
    except Exception as exc:
        return Response({'ok': False, 'error': f'采集任务提交失败：{exc}'}, status=502)
    return Response({'ok': True, 'data': {'submitted': True}})


# ---------------------------------------------------------------- 杀毒：次级页
def _av_audit_row(r):
    return {
        'id': r.id, 'username': r.username, 'action': r.action,
        'object_repr': r.object_repr or '',
        'old_status': r.old_status or '', 'new_status': r.new_status or '',
        'reason': r.reason or '', 'result': r.result,
        'created_at': _fmt(r.created_at),
    }


@api_view(['GET'])
@sso_required
def antivirus_audit(request):
    qs = AvAuditLog.objects.select_related('detection')
    q = (request.GET.get('q') or '').strip()
    if q:
        from django.db.models import Q
        qs = qs.filter(Q(username__icontains=q) | Q(object_repr__icontains=q))
    qs = qs.order_by('-id')
    return Response({'ok': True, 'data': page_data(qs, request, _av_audit_row)})


def _task_row(r):
    # 注意：输出字段叫 output（不是 stdout）——字段名搞错在有数据时才 500，
    # 空库测试测不出来，这里对着模型写。
    return {
        'id': r.id, 'task_ref': r.task_ref, 'name': r.name,
        'playbook': r.playbook, 'target_hosts': r.target_hosts or '',
        'status': r.status, 'status_display': r.get_status_display(),
        'initiated_by': r.initiated_by or '',
        'created_at': _fmt(r.created_at), 'finished_at': _fmt(r.finished_at),
        'output_head': (r.output or '')[:400],
    }


@api_view(['GET'])
@sso_required
def antivirus_tasks(request):
    from firewall.models import AnsibleTaskRecord
    qs = AnsibleTaskRecord.objects.filter(playbook__startswith='av_')
    status = (request.GET.get('status') or '').strip()
    if status:
        qs = qs.filter(status=status)
    qs = qs.order_by('-id')
    return Response({'ok': True, 'data': page_data(qs, request, _task_row)})
