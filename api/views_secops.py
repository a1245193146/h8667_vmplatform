"""防火墙 + 杀毒 API（阶段三）。逐条镜像两个模块的旧视图：

- 看板载荷直接复用各自 build_dashboard_data（页面与 JSON 同源的老规矩）；
- 关防火墙/删规则/回滚/审批/留存/恢复/清理/复核仍仅管理员；
- 页面读库绝不实时调 Ansible；开/关防火墙沿用旧实现【同步】下发 + 审计 +
  触发重采集（该行为与旧页一致，属模块既有取舍，不在此处更改）。
"""
import logging
from datetime import timedelta

from django.utils import timezone
from rest_framework.decorators import api_view
from rest_framework.response import Response

from antivirus.models import AvAuditLog, AvDetection
from antivirus.serializers import build_dashboard_data as av_dashboard
from firewall import views as fw_views
from firewall.models import FirewallHost, FirewallRule, FirewallRuleRequest
from firewall.serializers import build_dashboard_data as fw_dashboard
from resize.sso_utils import admin_required, get_sso_username, sso_required

logger = logging.getLogger(__name__)


def _fmt(dt):
    return timezone.localtime(dt).strftime('%Y-%m-%d %H:%M:%S') if dt else ''


def _paged(qs, request, page_size=20, serializer=None):
    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_no = 1
    total = qs.count()
    rows = list(qs.order_by(*('-id',))[(page_no - 1) * page_size: page_no * page_size]) \
        if not qs.query.order_by else list(qs[(page_no - 1) * page_size: page_no * page_size])
    return {'items': [serializer(r) for r in rows] if serializer else rows,
            'total': total, 'page': page_no, 'page_size': page_size}


# ---------------------------------------------------------------- 防火墙：看板

@api_view(['GET'])
@sso_required
def firewall_dashboard(request):
    return Response({'ok': True, 'data': fw_dashboard()})


# ---------------------------------------------------------------- 防火墙：主机

def _host_row(h):
    return {
        'id': h.id, 'ip': h.ip, 'hostname': h.hostname,
        'os_version': h.os_version or '', 'department': h.department or '',
        'firewall_status': h.firewall_status,
        'firewall_status_display': h.get_firewall_status_display(),
        'is_online': h.is_online, 'enabled': h.enabled,
        'last_ansible_status': h.last_ansible_status or '',
        'last_collection_time': _fmt(h.last_collection_time),
    }


@api_view(['GET'])
@sso_required
def firewall_hosts(request):
    qs = FirewallHost.objects.all().order_by('hostname')
    status = (request.GET.get('status') or '').strip()
    q = (request.GET.get('q') or '').strip()
    if status:
        qs = qs.filter(firewall_status=status)
    if q:
        from django.db.models import Q
        qs = qs.filter(Q(hostname__icontains=q) | Q(ip__icontains=q))
    return Response({'ok': True, 'data': _paged(qs, request, serializer=_host_row)})


@api_view(['POST'])
@sso_required
def firewall_hosts_sync(request):
    try:
        from firewall.tasks.collection import sync_inventory_task
        sync_inventory_task.delay()
    except Exception as exc:
        return Response({'ok': False, 'error': '同步任务提交失败：%s' % exc}, status=502)
    fw_views._audit(get_sso_username(request), 'sync_hosts',
                    object_repr='inventory', detail='SPA 手动触发')
    return Response({'ok': True, 'data': {'submitted': True}})


@api_view(['POST'])
@sso_required
def firewall_host_collect(request, hid):
    h = FirewallHost.objects.filter(id=hid).first()
    if h is None:
        return Response({'ok': False, 'error': '主机不存在'}, status=404)
    if not fw_views._trigger_collect(h.id):
        return Response({'ok': False, 'error': '采集任务提交失败，请联系管理员'}, status=502)
    fw_views._audit(get_sso_username(request), 'collect', host=h,
                    object_repr=str(h), detail='SPA 手动触发')
    return Response({'ok': True, 'data': {'submitted': True}})


@api_view(['POST'])
@admin_required
def firewall_host_firewall(request, hid):
    """开/关主机防火墙（沿用旧实现：同步下发 + 审计 + 触发重采集）。"""
    from django.conf import settings

    data = request.data if hasattr(request, 'data') else {}
    op = str(data.get('op') or '').strip()
    if op not in ('enable', 'disable'):
        return Response({'ok': False, 'error': '不支持的操作'}, status=400)
    h = FirewallHost.objects.filter(id=hid).first()
    if h is None:
        return Response({'ok': False, 'error': '主机不存在'}, status=404)
    username = get_sso_username(request)
    op_text = '开启' if op == 'enable' else '关闭'
    try:
        from firewall.services.ansible_executor import run_playbook
        result = run_playbook('set_profile.yml', {
            'target_host': h.ip,
            'profile': 'All',
            'fw_enabled': 'true' if op == 'enable' else 'false',
            'ansible_ip': settings.ANSIBLE_CONFIG['HOST'],
        }, initiated_by=username)
    except Exception as exc:
        fw_views._audit(username, f'{op}_firewall', host=h, object_repr=str(h),
                        result='failed', detail=str(exc))
        return Response({'ok': False, 'error': f'防火墙{op_text}任务执行失败：{exc}'}, status=502)

    fw_views._audit(username, f'{op}_firewall', host=h, object_repr=str(h),
                    task_ref=result.get('task_ref', ''),
                    result='success' if result.get('ok') else 'failed',
                    detail=result.get('error', ''))
    fw_views._trigger_collect(h.id)
    if result.get('ok'):
        return Response({'ok': True, 'data': {
            'message': f'主机 {h.hostname} 防火墙{op_text}命令已下发，正在重新采集状态'}})
    return Response({'ok': True, 'data': {
        'message': f'防火墙{op_text}命令已提交但执行未确认成功：{result.get("error", "")}'}})


# ---------------------------------------------------------------- 防火墙：规则

def _rule_row(r):
    return {
        'id': r.id, 'host_id': r.host_id,
        'host_name': r.host.hostname, 'host_ip': r.host.ip,
        'rule_name': r.rule_name, 'display_name': r.display_name or '',
        'source': r.source, 'status': r.status,
        'status_display': r.get_status_display(),
        'direction': r.direction, 'action': r.action, 'protocol': r.protocol,
        'program': r.program or '', 'remote_address': r.remote_address or '',
        'remote_port': r.remote_port or '', 'risk_level': r.risk_level,
        'hit_count': r.hit_count, 'last_hit_time': _fmt(r.last_hit_time),
        'expire_at': _fmt(r.expire_at), 'created_at': _fmt(r.created_at),
    }


@api_view(['GET'])
@sso_required
def firewall_rules(request):
    qs = FirewallRule.objects.select_related('host')
    status = (request.GET.get('status') or '').strip()
    source = (request.GET.get('source') or '').strip()
    q = (request.GET.get('q') or '').strip()
    if status:
        qs = qs.filter(status=status)
    if source:
        qs = qs.filter(source=source)
    if q:
        from django.db.models import Q
        qs = qs.filter(Q(rule_name__icontains=q) | Q(display_name__icontains=q)
                       | Q(program__icontains=q) | Q(host__hostname__icontains=q))
    qs = qs.order_by('-created_at')
    return Response({'ok': True, 'data': _paged(qs, request, serializer=_rule_row)})


@api_view(['POST'])
@admin_required
def firewall_rule_remove(request, rid):
    engine = fw_views._get_rule_engine()
    if engine is None:
        return Response({'ok': False, 'error': '规则引擎服务尚未就绪，请稍后再试'}, status=503)
    try:
        ok = engine.remove_rule(rid, operator=get_sso_username(request))
    except Exception as exc:
        return Response({'ok': False, 'error': f'规则删除异常：{exc}'}, status=500)
    if ok:
        return Response({'ok': True, 'data': {'message': '规则已删除'}})
    return Response({'ok': False, 'error': '规则删除失败（非本系统规则或主机不可达）'}, status=400)


@api_view(['POST'])
@admin_required
def firewall_rule_rollback(request, rid):
    engine = fw_views._get_rule_engine()
    if engine is None:
        return Response({'ok': False, 'error': '规则引擎服务尚未就绪，请稍后再试'}, status=503)
    try:
        ok = engine.rollback_rule(rid, operator=get_sso_username(request))
    except Exception as exc:
        return Response({'ok': False, 'error': f'规则回滚异常：{exc}'}, status=500)
    if ok:
        return Response({'ok': True, 'data': {'message': '规则已回滚'}})
    return Response({'ok': False, 'error': '规则回滚失败（非本系统规则或主机不可达）'}, status=400)


# ---------------------------------------------------------------- 防火墙：策略申请

def _request_row(r):
    return {
        'id': r.id, 'host_id': r.host_id,
        'host_name': r.host.hostname, 'host_ip': r.host.ip,
        'application': r.application, 'program': r.program or '',
        'direction': r.direction, 'protocol': r.protocol,
        'remote_address': r.remote_address or '', 'remote_port': r.remote_port or '',
        'reason': r.reason, 'is_temporary': r.is_temporary,
        'expire_days': r.expire_days, 'applicant': r.applicant,
        'status': r.status, 'status_display': r.get_status_display(),
        'reviewer': r.reviewer or '', 'reviewed_at': _fmt(r.reviewed_at),
        'reject_reason': r.reject_reason or '', 'created_at': _fmt(r.created_at),
    }


@api_view(['GET'])
@sso_required
def firewall_requests(request):
    qs = FirewallRuleRequest.objects.select_related('host')
    status = (request.GET.get('status') or '').strip()
    if status:
        qs = qs.filter(status=status)
    qs = qs.order_by('-created_at')
    return Response({'ok': True, 'data': _paged(qs, request, serializer=_request_row)})


@api_view(['POST'])
@sso_required
def firewall_request_new(request):
    """新建策略申请（镜像旧 request_new：登录即可提交，status='pending'）。"""
    data = request.data if hasattr(request, 'data') else {}
    host = FirewallHost.objects.filter(id=data.get('host'), enabled=True).first()
    if host is None:
        return Response({'ok': False, 'error': '请选择一台纳管中的主机'}, status=400)
    application = str(data.get('application') or '').strip()
    reason = str(data.get('reason') or '').strip()
    if not application or not reason:
        return Response({'ok': False, 'error': '应用名称与申请原因必填'}, status=400)
    direction = str(data.get('direction') or 'Outbound')
    protocol = str(data.get('protocol') or 'TCP')
    if direction not in ('Inbound', 'Outbound'):
        direction = 'Outbound'
    if protocol not in ('TCP', 'UDP', 'Any'):
        protocol = 'TCP'
    is_temporary = bool(data.get('is_temporary'))
    try:
        expire_days = int(data.get('expire_days') or 30)
    except (TypeError, ValueError):
        expire_days = 30

    username = get_sso_username(request)
    req = FirewallRuleRequest.objects.create(
        host=host, application=application,
        program=str(data.get('program') or '').strip(),
        direction=direction, protocol=protocol,
        remote_address=str(data.get('remote_address') or '').strip() or 'Any',
        remote_port=str(data.get('remote_port') or '').strip(),
        reason=reason, is_temporary=is_temporary, expire_days=expire_days,
        applicant=username, status='pending',
    )
    fw_views._audit(username, 'create_rule', host=host,
                    object_repr=f'策略申请#{req.id} {application}',
                    new={'application': application, 'direction': direction,
                         'protocol': protocol,
                         'remote_address': req.remote_address,
                         'remote_port': req.remote_port},
                    detail=reason)
    return Response({'ok': True, 'data': {'id': req.id}})


@api_view(['POST'])
@admin_required
def firewall_request_review(request, rid):
    """审批（镜像旧 request_review：approve 建规则并下发；reject 记原因）。"""
    data = request.data if hasattr(request, 'data') else {}
    op = str(data.get('op') or '').strip()
    req = FirewallRuleRequest.objects.select_related('host').filter(id=rid).first()
    if req is None:
        return Response({'ok': False, 'error': '申请不存在'}, status=404)
    if req.status != 'pending':
        return Response({'ok': False, 'error': '该申请已处理'}, status=400)
    username = get_sso_username(request)

    if op == 'approve':
        req.status = 'approved'
        req.reviewer = username
        req.reviewed_at = timezone.now()
        req.save(update_fields=['status', 'reviewer', 'reviewed_at', 'updated_at'])
        expire_at = timezone.now() + timedelta(days=req.expire_days) if req.is_temporary else None
        fp = fw_views._rule_fingerprint(req.direction, req.protocol, req.program,
                                        req.remote_address, req.remote_port)
        rule = FirewallRule(
            host=req.host, display_name=req.application, direction=req.direction,
            action='Allow', protocol=req.protocol, program=req.program,
            remote_address=req.remote_address, remote_port=req.remote_port,
            source='request', status='pending_deploy',
            risk_level=getattr(req, 'risk_level', 'medium'),
            fingerprint=fp, expire_at=expire_at,
        )
        engine = fw_views._get_rule_engine()
        rule.rule_name = engine.build_rule_name(rule) if engine else f'AUTO-ITOPS-REQ-{fp[:16]}'
        rule.save()
        message = f'申请 #{req.id} 已批准，规则已创建'
        if engine is not None:
            try:
                ok = engine.deploy_rule(rule.id, operator=username)
            except Exception as exc:
                ok = False
                message += f'（下发异常：{exc}，可在规则列表稍后重试）'
            message += '，规则已下发到 %s' % req.host.hostname if ok else \
                '，但规则下发失败，可在规则列表稍后重试'
        else:
            message += '；规则引擎尚未就绪，待其上线后自动下发'
        fw_views._audit(username, 'approve', host=req.host,
                        object_repr=f'策略申请#{req.id} {req.application}',
                        new={'rule_id': rule.id, 'rule_name': rule.rule_name})
        return Response({'ok': True, 'data': {'message': message}})
    if op == 'reject':
        reason = str(data.get('reject_reason') or '').strip()
        req.status = 'rejected'
        req.reviewer = username
        req.reviewed_at = timezone.now()
        req.reject_reason = reason
        req.save(update_fields=['status', 'reviewer', 'reviewed_at',
                                'reject_reason', 'updated_at'])
        fw_views._audit(username, 'reject', host=req.host,
                        object_repr=f'策略申请#{req.id} {req.application}',
                        detail=reason)
        return Response({'ok': True, 'data': {'message': f'申请 #{req.id} 已驳回'}})
    return Response({'ok': False, 'error': '不支持的审批操作'}, status=400)


# ---------------------------------------------------------------- 杀毒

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
    return Response({'ok': True, 'data': _paged(qs, request, serializer=_detection_row)})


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
        return Response({'ok': False, 'error': f'留存任务提交失败：{exc}'}, status=502)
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
@admin_required
def antivirus_collect_all(request):
    try:
        from antivirus.tasks.collection import collect_all_hosts_task
        collect_all_hosts_task.delay()
    except Exception as exc:
        return Response({'ok': False, 'error': f'采集任务提交失败：{exc}'}, status=502)
    return Response({'ok': True, 'data': {'submitted': True}})


# ---------------------------------------------------------------- 防火墙：次级页（收尾阶段补齐，收编前的最后一块）

def _list_page(qs, request, serializer, page_size=20, default_order='-id'):
    if not qs.query.order_by:
        qs = qs.order_by(default_order)
    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_no = 1
    total = qs.count()
    rows = list(qs[(page_no - 1) * page_size: page_no * page_size])
    return Response({'ok': True, 'data': {
        'items': [serializer(r) for r in rows],
        'total': total, 'page': page_no, 'page_size': page_size,
    }})


def _comm_row(r):
    return {
        'id': r.id, 'host': r.host.hostname, 'host_ip': r.host.ip,
        'program': r.program or '', 'process_name': r.process_name or '',
        'protocol': r.protocol, 'direction': r.direction,
        'remote_ip': r.remote_ip, 'remote_port': r.remote_port,
        'risk_level': r.risk_level, 'hit_count': r.hit_count,
        'first_seen': _fmt(r.first_seen), 'last_seen': _fmt(r.last_seen),
    }


@api_view(['GET'])
@sso_required
def firewall_communications(request):
    """通信关系：主机→程序→协议→目标IP→端口 五级展示 + 筛选（镜像旧页）。"""
    from firewall.models import CommunicationRelation
    qs = CommunicationRelation.objects.select_related('host')
    f_host = (request.GET.get('host') or '').strip()
    f_ip = (request.GET.get('ip') or '').strip()
    f_port = (request.GET.get('port') or '').strip()
    f_app = (request.GET.get('app') or '').strip()
    if f_host:
        from django.db.models import Q
        qs = qs.filter(Q(host__hostname__icontains=f_host) | Q(host__ip__icontains=f_host))
    if f_ip:
        qs = qs.filter(remote_ip__icontains=f_ip)
    if f_port.isdigit():
        qs = qs.filter(remote_port=int(f_port))
    if f_app:
        from django.db.models import Q
        qs = qs.filter(Q(program__icontains=f_app) | Q(process_name__icontains=f_app))
    qs = qs.order_by('host__hostname', 'program', 'protocol', 'remote_ip', 'remote_port')
    return _list_page(qs, request, _comm_row)


def _audit_row(r):
    return {
        'id': r.id, 'username': r.username, 'action': r.action,
        'host': r.host.hostname if r.host_id and r.host else '',
        'object_repr': r.object_repr or '', 'result': r.result,
        'detail': (r.detail or '')[:300],
        'old_value': r.old_value or '', 'new_value': r.new_value or '',
        'ansible_task_ref': r.ansible_task_ref or '',
        'created_at': _fmt(r.created_at),
    }


@api_view(['GET'])
@sso_required
def firewall_audit(request):
    from firewall.models import FirewallAuditLog
    qs = FirewallAuditLog.objects.select_related('host')
    q = (request.GET.get('q') or '').strip()
    if q:
        from django.db.models import Q
        qs = qs.filter(Q(username__icontains=q) | Q(object_repr__icontains=q)
                       | Q(action__icontains=q))
    qs = qs.order_by('-id')
    return _list_page(qs, request, _audit_row)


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
def firewall_tasks(request):
    from firewall.models import AnsibleTaskRecord
    qs = AnsibleTaskRecord.objects.all()
    status = (request.GET.get('status') or '').strip()
    if status:
        qs = qs.filter(status=status)
    qs = qs.order_by('-id')
    return _list_page(qs, request, _task_row)


@api_view(['GET'])
@sso_required
def firewall_host_detail(request, hid):
    """单台主机：规则全量 + 最近 DROP 事件（镜像旧 host_detail）。"""
    h = FirewallHost.objects.filter(id=hid).first()
    if h is None:
        return Response({'ok': False, 'error': '主机不存在'}, status=404)
    rules = [_rule_row(r) for r in h.rules.exclude(status='deleted').order_by('status', '-created_at')]
    drops = [{
        'timestamp': _fmt(e.timestamp), 'action': e.action,
        'protocol': e.protocol, 'src_ip': e.src_ip, 'dst_ip': e.dst_ip,
        'src_port': e.src_port, 'dst_port': e.dst_port,
        'process_name': e.process_name or '',
    } for e in h.events.filter(action='DROP').order_by('-timestamp')[:20]]
    return Response({'ok': True, 'data': {
        'host': _host_row(h), 'rules': rules, 'drop_events': drops,
    }})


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
    from antivirus.models import AvAuditLog
    qs = AvAuditLog.objects.select_related('detection')
    q = (request.GET.get('q') or '').strip()
    if q:
        from django.db.models import Q
        qs = qs.filter(Q(username__icontains=q) | Q(object_repr__icontains=q))
    qs = qs.order_by('-id')
    return _list_page(qs, request, _av_audit_row)


@api_view(['GET'])
@sso_required
def antivirus_tasks(request):
    from firewall.models import AnsibleTaskRecord
    qs = AnsibleTaskRecord.objects.filter(playbook__startswith='av_')
    status = (request.GET.get('status') or '').strip()
    if status:
        qs = qs.filter(status=status)
    qs = qs.order_by('-id')
    return _list_page(qs, request, _task_row)
