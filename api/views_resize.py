"""磁盘扩容 API（阶段二）+ 平台自助子功能 API（收尾阶段：域名/授权/信任站点/变更）。

逐条镜像 resize/views.py 的服务端逻辑：

- 提交侧防篡改：disk_key/current_size 前端传什么都不算数，后端重查 vCenter 覆盖；
- 快照拦截不落库；<200GB 且存储足（含 100GB 预留）自动批准并派发，否则转人工；
- 审批/驳回的状态迁移与旧 admin_approve/admin_reject 完全一致；
- 历史可见性：管理员全量，普通用户只看自己；
- 域名一律人工审批；授权/信任站点提交即执行；变更登记默认同意（级别由模型自动判定）。

不在这里复写 vCenter 查询/审批阈值——阈值用 vc_service 的常量，唯一口径。
"""
import ipaddress
import logging
import re

from django.utils import timezone
from rest_framework.decorators import api_view
from rest_framework.response import Response

from resize.models import (
    ChangeRecord, DiskResizeTask, DomainTask, ServerAuthTask, TrustSiteTask,
    AUTO_APPROVE_MAX_ADD_GB,
)
from resize.sso_utils import admin_required, get_sso_username, is_admin, sso_required
from resize.services import vc_service

logger = logging.getLogger(__name__)

_HOST_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')


def _fmt(dt):
    return timezone.localtime(dt).strftime('%Y-%m-%d %H:%M:%S') if dt else ''


def _task_row(t, full=False):
    row = {
        'id': t.id,
        'applicant': t.applicant,
        'vm_ip': t.vm_ip,
        'disk_key': t.disk_key,
        'disk_label': t.disk_label,
        'drive_letter': t.drive_letter or '',
        'current_size': t.current_size,
        'add_size': t.add_size,
        'datastore_name': t.datastore_name or '',
        'datastore_free_gb': t.datastore_free_gb,
        'reason': t.reason or '',
        'approval_status': t.approval_status,
        'approved_by': t.approved_by or '',
        'approved_at': _fmt(t.approved_at),
        'reject_reason': t.reject_reason or '',
        'status': t.status,
        'status_display': t.get_status_display(),
        'create_time': _fmt(t.create_time),
        'finish_time': _fmt(t.finish_time),
        'result': (t.result or '') if full else (t.result or '')[:300],
    }
    return row


@api_view(['GET'])
@sso_required
def vm_disks(request):
    """按 IP 查 vCenter 磁盘列表（提交表单的"查询磁盘"按钮）。"""
    vm_ip = (request.GET.get('ip') or '').strip()
    if not vm_ip:
        return Response({'ok': False, 'error': 'IP 不能为空'}, status=400)
    try:
        info = vc_service.get_vm_info(vm_ip)
    except Exception as e:
        return Response({'ok': False, 'error': str(e)}, status=500)
    return Response({'ok': True, 'data': {
        'disks': info['disks'],
        'vm_status': {
            'has_snapshot': info['has_snapshot'],
            'power_state': info['power_state'],
            'vm_name': info['vm_name'],
        },
        # 提交前的实时提示用：free 与 add+预留 的比较口径也在提交时后端重算
        'safe_reserved_gb': vc_service.SAFE_RESERVED_GB,
        'max_add_gb': vc_service.MAX_ADD_GB,
        'auto_approve_max_gb': AUTO_APPROVE_MAX_ADD_GB,
    }})


@api_view(['POST'])
@sso_required
def task_create(request):
    """提交扩容申请。校验/防篡改/快照拦截/自动审批与旧 submit_resize 逐句对齐。"""
    data = request.data if hasattr(request, 'data') else {}
    vm_ip = str(data.get('vm_ip') or '').strip()
    disk_key = str(data.get('disk_key') or '').strip()
    reason = str(data.get('reason') or '').strip()
    drive_letter = str(data.get('drive_letter') or '').strip().upper()
    try:
        add_size = int(data.get('add_size'))
    except (TypeError, ValueError):
        add_size = 0

    try:
        ipaddress.ip_address(vm_ip)
    except ValueError:
        return Response({'ok': False, 'error': '请输入合法的虚拟机 IP'}, status=400)
    if not disk_key:
        return Response({'ok': False, 'error': '请选择要扩容的磁盘'}, status=400)
    if not reason:
        return Response({'ok': False, 'error': '请填写扩容原因'}, status=400)
    if not (1 <= add_size <= vc_service.MAX_ADD_GB):
        return Response({'ok': False, 'error': '扩容容量须在 1~%dGB 之间' % vc_service.MAX_ADD_GB},
                        status=400)
    if drive_letter and not ('A' <= drive_letter <= 'Z'):
        return Response({'ok': False, 'error': '盘符须为单个字母（A-Z）'}, status=400)

    # 防篡改重查：disk_key 等字段来自前端，全部以 vCenter 实时数据覆盖
    try:
        vm_info = vc_service.get_vm_info(vm_ip)
        disk = next((d for d in vm_info['disks'] if d['disk_key'] == disk_key), None)
        if disk is None:
            raise Exception('未找到所选磁盘: %s，请重新查询后选择' % disk_key)
    except Exception as e:
        return Response({'ok': False, 'error': str(e)}, status=400)

    if vm_info['has_snapshot']:
        return Response({'ok': False, 'error': '该虚拟机存在快照，无法在原磁盘扩容。请先删除快照后重试。'},
                        status=400)

    task = DiskResizeTask(
        applicant=get_sso_username(request),
        vm_ip=vm_ip,
        disk_key=disk_key,
        disk_label=disk['label'],
        drive_letter=drive_letter or None,
        current_size=disk['size_gb'],
        datastore_name=disk['datastore'],
        datastore_free_gb=disk['free_space_gb'],
        add_size=add_size,
        reason=reason,
    )

    storage_ok = disk['free_space_gb'] >= add_size + vc_service.SAFE_RESERVED_GB
    if not task.needs_approval and storage_ok:
        task.approval_status = 'auto_approved'
        task.approved_by = 'system'
        task.approved_at = timezone.now()
        task.status = 'pending'
        task.save()
        from resize.tasks import execute_resize_task
        try:
            execute_resize_task.delay(task.id)
        except Exception:
            logger.exception('任务队列不可用: task_id=%s', task.id)
            task.status = 'failed'
            task.result = '任务队列不可用，请联系管理员'
            task.save(update_fields=['status', 'result'])
        return Response({'ok': True, 'data': _task_row(task, full=True)})

    task.approval_status = 'pending'
    task.status = 'pending_approval'
    task.save()
    return Response({'ok': True, 'data': _task_row(task, full=True)})


@api_view(['GET'])
@sso_required
def tasks_list(request):
    """扩容历史：管理员全量，普通用户只看自己。"""
    qs = DiskResizeTask.objects.all()
    if not is_admin(request):
        qs = qs.filter(applicant=get_sso_username(request))
    f_status = (request.GET.get('status') or '').strip()
    f_ip = (request.GET.get('ip') or '').strip()
    if f_status:
        qs = qs.filter(status=f_status)
    if f_ip:
        qs = qs.filter(vm_ip__icontains=f_ip)
    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except ValueError:
        page_no = 1
    page_size = 20
    total = qs.count()
    rows = list(qs.order_by('-id')[(page_no - 1) * page_size: page_no * page_size])
    return Response({'ok': True, 'data': {
        'items': [_task_row(t) for t in rows],
        'total': total, 'page': page_no, 'page_size': page_size,
        'is_admin': is_admin(request),
    }})


@api_view(['GET'])
@sso_required
def task_detail(request, task_id):
    """任务详情（轮询同一接口：申请人本人或管理员可见，与旧口径一致）。"""
    t = DiskResizeTask.objects.filter(id=task_id).first()
    if t is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    if t.applicant != get_sso_username(request) and not is_admin(request):
        return Response({'ok': False, 'error': '无权限'}, status=403)
    return Response({'ok': True, 'data': _task_row(t, full=True)})


@api_view(['GET'])
@admin_required
def pending_counts(request):
    """各审批入口的待审批数（仅管理员）。侧边栏红点与审批 tab 角标共用这一个数。"""
    return Response({'ok': True, 'data': {
        'resize': DiskResizeTask.objects.filter(approval_status='pending').count(),
        'domain': DomainTask.objects.filter(approval_status='pending').count(),
    }})


@api_view(['GET'])
@admin_required
def approvals_list(request):
    """待审批列表（仅管理员）。"""
    qs = DiskResizeTask.objects.filter(approval_status='pending').order_by('-id')
    return Response({'ok': True, 'data': {
        'items': [_task_row(t) for t in qs[:100]],
        'total': qs.count(),
    }})


@api_view(['POST'])
@admin_required
def approval_approve(request, task_id):
    """批准：迁移与旧 admin_approve 一致，批准即派发异步执行。"""
    t = DiskResizeTask.objects.filter(id=task_id).first()
    if t is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    if t.approval_status != 'pending':
        return Response({'ok': False, 'error': '该申请已处理'}, status=400)
    t.approval_status = 'approved'
    t.approved_by = get_sso_username(request)
    t.approved_at = timezone.now()
    t.status = 'pending'
    t.save()
    from resize.tasks import execute_resize_task
    try:
        execute_resize_task.delay(t.id)
    except Exception:
        logger.exception('任务队列不可用: task_id=%s', t.id)
        t.status = 'failed'
        t.result = '任务队列不可用，请联系管理员'
        t.save(update_fields=['status', 'result'])
        return Response({'ok': False, 'error': '任务队列不可用，请联系管理员'}, status=502)
    return Response({'ok': True, 'data': _task_row(t, full=True)})


@api_view(['POST'])
@admin_required
def approval_reject(request, task_id):
    """驳回：必须带原因。"""
    data = request.data if hasattr(request, 'data') else {}
    reason = str(data.get('reject_reason') or '').strip()
    if not reason:
        return Response({'ok': False, 'error': '请填写驳回原因'}, status=400)
    t = DiskResizeTask.objects.filter(id=task_id).first()
    if t is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    if t.approval_status != 'pending':
        return Response({'ok': False, 'error': '该申请已处理'}, status=400)
    t.approval_status = 'rejected'
    t.approved_by = get_sso_username(request)
    t.approved_at = timezone.now()
    t.reject_reason = reason
    t.status = 'rejected'
    t.save()
    return Response({'ok': True, 'data': _task_row(t, full=True)})


# ================================================================= 域名配置

def _domain_row(t, full=False):
    return {
        'id': t.id, 'applicant': t.applicant,
        'domain': t.domain, 'backend_ip': t.backend_ip, 'port': t.port,
        'reason': t.reason or '',
        'approval_status': t.approval_status,
        'approved_by': t.approved_by or '', 'approved_at': _fmt(t.approved_at),
        'reject_reason': t.reject_reason or '',
        'status': t.status, 'status_display': t.get_status_display(),
        'result': (t.result or '') if full else (t.result or '')[:300],
        'create_time': _fmt(t.create_time), 'finish_time': _fmt(t.finish_time),
    }


@api_view(['GET'])
@sso_required
def domain_list(request):
    qs = DomainTask.objects.all()
    if not is_admin(request):
        qs = qs.filter(applicant=get_sso_username(request))
    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_no = 1
    total = qs.count()
    rows = list(qs.order_by('-id')[(page_no - 1) * 20: page_no * 20])
    return Response({'ok': True, 'data': {
        'items': [_domain_row(t) for t in rows],
        'total': total, 'page': page_no, 'page_size': 20,
        'is_admin': is_admin(request),
    }})


@api_view(['GET', 'POST'])
@sso_required
def domain_submit(request):
    """域名一律人工审批：nginx 反代/DNS/SSL 任一步失败都不该无人复核。"""
    if request.method == 'GET':
        return Response({'ok': True, 'data': {'suffix': '.4307.com'}})
    data = request.data if hasattr(request, 'data') else {}
    domain = str(data.get('domain') or '').strip().lower()
    backend_ip = str(data.get('backend_ip') or '').strip()
    reason = str(data.get('reason') or '').strip()
    try:
        port = int(data.get('port'))
    except (TypeError, ValueError):
        port = 0
    if not domain.endswith('.4307.com'):
        return Response({'ok': False, 'error': '域名必须以 .4307.com 结尾，例如: myapp.4307.com'}, status=400)
    if DomainTask.objects.filter(domain=domain).exists():
        return Response({'ok': False, 'error': '该域名已存在申请记录'}, status=400)
    try:
        ipaddress.ip_address(backend_ip)
    except ValueError:
        return Response({'ok': False, 'error': '请输入合法的后端 IP'}, status=400)
    if not (1 <= port <= 65535):
        return Response({'ok': False, 'error': '端口须在 1~65535 之间'}, status=400)
    if not reason:
        return Response({'ok': False, 'error': '请填写申请原因'}, status=400)

    t = DomainTask.objects.create(
        applicant=get_sso_username(request), domain=domain,
        backend_ip=backend_ip, port=port, reason=reason,
        approval_status='pending', status='pending_approval',
    )
    return Response({'ok': True, 'data': _domain_row(t, full=True)})


@api_view(['GET'])
@sso_required
def domain_detail(request, task_id):
    t = DomainTask.objects.filter(id=task_id).first()
    if t is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    if t.applicant != get_sso_username(request) and not is_admin(request):
        return Response({'ok': False, 'error': '无权限'}, status=403)
    return Response({'ok': True, 'data': _domain_row(t, full=True)})


@api_view(['GET'])
@admin_required
def domain_approvals(request):
    qs = DomainTask.objects.filter(approval_status='pending').order_by('-id')
    return Response({'ok': True, 'data': {'items': [_domain_row(t) for t in qs[:100]],
                                          'total': qs.count()}})


@api_view(['POST'])
@admin_required
def domain_approve(request, task_id):
    t = DomainTask.objects.filter(id=task_id).first()
    if t is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    if t.approval_status != 'pending':
        return Response({'ok': False, 'error': '该申请已处理'}, status=400)
    t.approval_status = 'approved'
    t.approved_by = get_sso_username(request)
    t.approved_at = timezone.now()
    t.status = 'pending'
    t.save()
    from resize.tasks import execute_domain_task
    try:
        execute_domain_task.delay(t.id)
    except Exception:
        logger.exception('任务队列不可用: domain task %s', t.id)
        t.status = 'failed'
        t.result = '任务队列不可用，请联系管理员'
        t.save(update_fields=['status', 'result'])
        return Response({'ok': False, 'error': '任务队列不可用，请联系管理员'}, status=502)
    return Response({'ok': True, 'data': _domain_row(t, full=True)})


@api_view(['POST'])
@admin_required
def domain_reject(request, task_id):
    data = request.data if hasattr(request, 'data') else {}
    reason = str(data.get('reject_reason') or '').strip()
    if not reason:
        return Response({'ok': False, 'error': '请填写驳回原因'}, status=400)
    t = DomainTask.objects.filter(id=task_id).first()
    if t is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    if t.approval_status != 'pending':
        return Response({'ok': False, 'error': '该申请已处理'}, status=400)
    t.approval_status = 'rejected'
    t.approved_by = get_sso_username(request)
    t.approved_at = timezone.now()
    t.reject_reason = reason
    t.status = 'rejected'
    t.save()
    return Response({'ok': True, 'data': _domain_row(t, full=True)})


# ================================================================= 服务器授权 / 受信任站点

def _simple_row(t):
    return {
        'id': t.id, 'applicant': t.applicant,
        'target': getattr(t, 'hostname_ip', None) or getattr(t, 'domain', ''),
        'login_account': getattr(t, 'login_account', ''),
        'domain': getattr(t, 'domain', ''),
        'reason': t.reason or '',
        'status': t.status, 'status_display': t.get_status_display(),
        'result': (t.result or '')[:300],
        'create_time': _fmt(t.create_time), 'finish_time': _fmt(t.finish_time),
    }


def _generic_list(request, model):
    qs = model.objects.all()
    if not is_admin(request):
        qs = qs.filter(applicant=get_sso_username(request))
    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_no = 1
    total = qs.count()
    rows = list(qs.order_by('-id')[(page_no - 1) * 20: page_no * 20])
    return Response({'ok': True, 'data': {
        'items': [_simple_row(t) for t in rows],
        'total': total, 'page': page_no, 'page_size': 20,
        'is_admin': is_admin(request),
    }})


@api_view(['GET'])
@sso_required
def serverauth_list(request):
    return _generic_list(request, ServerAuthTask)


@api_view(['POST'])
@sso_required
def serverauth_submit(request):
    """提交即执行：写 AD userWorkstations + 本地管理员组。"""
    data = request.data if hasattr(request, 'data') else {}
    login_account = str(data.get('login_account') or '').strip()
    hostname_ip = str(data.get('hostname_ip') or '').strip()
    reason = str(data.get('reason') or '').strip()
    parts = [p.strip() for p in hostname_ip.split(',') if p.strip()]
    if not login_account:
        return Response({'ok': False, 'error': '授权域账号不能为空'}, status=400)
    if not parts:
        return Response({'ok': False, 'error': '请输入至少一个服务器 IP/主机名'}, status=400)
    bad = [p for p in parts if not _HOST_RE.match(p)]
    if bad:
        return Response({'ok': False, 'error': '这些主机标识含非法字符：%s' % '、'.join(bad[:5])}, status=400)
    if not reason:
        return Response({'ok': False, 'error': '请填写授权原因'}, status=400)
    t = ServerAuthTask.objects.create(
        applicant=get_sso_username(request), login_account=login_account,
        hostname_ip=','.join(parts), reason=reason,
        approval_status='auto_approved', approved_by='system',
        approved_at=timezone.now(), status='pending',
    )
    from resize.tasks import execute_server_auth_task
    try:
        execute_server_auth_task.delay(t.id)
    except Exception:
        logger.exception('任务队列不可用: server_auth %s', t.id)
        t.status = 'failed'
        t.result = '任务队列不可用，请联系管理员'
        t.save(update_fields=['status', 'result'])
        return Response({'ok': False, 'error': '任务队列不可用，请联系管理员'}, status=502)
    return Response({'ok': True, 'data': _simple_row(t)})


@api_view(['GET'])
@sso_required
def trustsite_list(request):
    return _generic_list(request, TrustSiteTask)


@api_view(['POST'])
@sso_required
def trustsite_submit(request):
    """提交即执行：WinRM 到 GPO 服务器更新受信任站点组策略。"""
    data = request.data if hasattr(request, 'data') else {}
    domain = str(data.get('domain') or '').strip()
    reason = str(data.get('reason') or '').strip()
    if not domain or '.' not in domain:
        return Response({'ok': False, 'error': '无效的域名格式'}, status=400)
    if not reason:
        return Response({'ok': False, 'error': '请填写申请原因'}, status=400)
    t = TrustSiteTask.objects.create(
        applicant=get_sso_username(request), domain=domain, reason=reason,
        approval_status='auto_approved', approved_by='system',
        approved_at=timezone.now(), status='pending',
    )
    from resize.tasks import execute_trust_site_task
    try:
        execute_trust_site_task.delay(t.id)
    except Exception:
        logger.exception('任务队列不可用: trust_site %s', t.id)
        t.status = 'failed'
        t.result = '任务队列不可用，请联系管理员'
        t.save(update_fields=['status', 'result'])
        return Response({'ok': False, 'error': '任务队列不可用，请联系管理员'}, status=502)
    return Response({'ok': True, 'data': _simple_row(t)})


# ================================================================= 变更登记

CHANGE_TYPES = dict(ChangeRecord._meta.get_field('change_type').choices)


def _change_row(t):
    return {
        'id': t.id, 'serial_no': t.serial_no, 'change_type': t.change_type,
        'change_type_display': t.get_change_type_display(),
        'server_ip': t.server_ip, 'reason': t.reason or '',
        'impact_scope': t.impact_scope or '', 'rollback_plan': t.rollback_plan or '',
        'level': t.level, 'applicant': t.applicant,
        'approved_by': t.approved_by or '',
        'create_time': _fmt(t.implement_time),
    }


@api_view(['GET'])
@sso_required
def change_list(request):
    # 旧页口径：变更登记全员可见（不是审批制，是登记制）
    qs = ChangeRecord.objects.all().order_by('-id')
    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_no = 1
    total = qs.count()
    rows = list(qs[(page_no - 1) * 20: page_no * 20])
    return Response({'ok': True, 'data': {
        'items': [_change_row(t) for t in rows],
        'total': total, 'page': page_no, 'page_size': 20,
        'change_types': [{'value': v, 'label': l} for v, l in CHANGE_TYPES.items()],
    }})


@api_view(['POST'])
@sso_required
def change_submit(request):
    """登记即生效（审批默认同意）；级别由模型 save() 按变更类型自动判定。"""
    data = request.data if hasattr(request, 'data') else {}
    serial_no = str(data.get('serial_no') or '').strip()
    change_type = str(data.get('change_type') or '').strip()
    server_ip = str(data.get('server_ip') or '').strip()
    reason = str(data.get('reason') or '').strip()
    impact_scope = str(data.get('impact_scope') or '').strip()
    rollback_plan = str(data.get('rollback_plan') or '').strip()
    if not serial_no:
        return Response({'ok': False, 'error': '请填写变更单号'}, status=400)
    if change_type not in CHANGE_TYPES:
        return Response({'ok': False, 'error': '请选择变更类型'}, status=400)
    if not server_ip:
        return Response({'ok': False, 'error': '请填写涉及服务器'}, status=400)
    if not reason:
        return Response({'ok': False, 'error': '请填写变更原因'}, status=400)
    parts = [p.strip() for p in server_ip.replace('，', ',').split(',') if p.strip()]
    bad = [p for p in parts if not _HOST_RE.match(p)]
    if bad:
        return Response({'ok': False, 'error': '服务器标识含非法字符：%s' % '、'.join(bad[:5])}, status=400)

    t = ChangeRecord(
        serial_no=serial_no, change_type=change_type, server_ip=','.join(parts),
        reason=reason, impact_scope=impact_scope, rollback_plan=rollback_plan,
        applicant=get_sso_username(request),
        approval_status='approved', approved_by='system',
    )
    t.save()  # save() 自动判级 / 补默认回退方案 / 补审批时间
    return Response({'ok': True, 'data': _change_row(t)})
