"""主机清单 API：纳管主机的查看、inventory 同步、启用停用。

数据是 firewall.FirewallHost——原防火墙模块的主机资产表，现在是杀毒、运维分析、
链路看板、服务器运维共用的主机清单；防火墙模块 2026-12 下线后，维护入口挪到这里
（系统管理 → 主机清单）。

- 列表：登录即可（服务器运维选主机、杀毒白名单都要先知道有哪些机器）；
- 手动同步 / 启用停用：仅管理员，并写入配置审计（谁在什么时候停了哪台）。
只查库，不在请求里连 Ansible：同步经 Celery 任务异步执行，结果看执行留痕。
"""
import logging

from django.db.models import Q
from django.utils import timezone
from rest_framework.decorators import api_view
from rest_framework.response import Response

from api.views import page_data
from firewall.models import AnsibleTaskRecord, FirewallHost
from resize.sso_utils import admin_required, get_sso_username, sso_required

logger = logging.getLogger(__name__)

SYNC_PLAYBOOK = 'sync_inventory_hosts.yml'


def _fmt(dt):
    return timezone.localtime(dt).strftime('%Y-%m-%d %H:%M:%S') if dt else ''


def _host_row(h):
    return {
        'id': h.id, 'ip': h.ip, 'hostname': h.hostname,
        'os_version': h.os_version or '', 'department': h.department or '',
        'ansible_group': h.ansible_group or '',
        'is_online': h.is_online, 'enabled': h.enabled,
        'updated_at': _fmt(h.updated_at),
    }


def _last_sync():
    """最近一次 inventory 同步的结果：页面据此显示"上次同步成功/失败"。"""
    row = (AnsibleTaskRecord.objects.filter(playbook=SYNC_PLAYBOOK)
           .order_by('-id')
           .values('task_ref', 'status', 'finished_at', 'created_at', 'initiated_by')
           .first())
    if row is None:
        return None
    labels = dict(AnsibleTaskRecord._meta.get_field('status').choices)
    return {'task_ref': row['task_ref'], 'status': row['status'],
            'status_display': labels.get(row['status'], row['status']),
            'at': _fmt(row['finished_at'] or row['created_at']),
            'initiated_by': row['initiated_by'] or ''}


@api_view(['GET'])
@sso_required
def hosts_list(request):
    """分页列表。q 匹配 IP/主机名/系统；enabled、ansible_group 精确筛选。"""
    qs = FirewallHost.objects.all().order_by('ip')
    q = (request.GET.get('q') or '').strip()
    enabled = (request.GET.get('enabled') or '').strip().lower()
    group = (request.GET.get('group') or '').strip()
    if q:
        qs = qs.filter(Q(ip__icontains=q) | Q(hostname__icontains=q)
                       | Q(os_version__icontains=q))
    if enabled in ('true', '1', 'yes'):
        qs = qs.filter(enabled=True)
    elif enabled in ('false', '0', 'no'):
        qs = qs.filter(enabled=False)
    if group:
        qs = qs.filter(ansible_group=group)
    data = page_data(qs, request, _host_row)
    live = FirewallHost.objects.filter(enabled=True)
    data.update({
        'total_hosts': FirewallHost.objects.count(),
        'enabled_hosts': live.count(),
        'online_hosts': live.filter(is_online=True).count(),
        'groups': sorted(set(FirewallHost.objects.exclude(ansible_group='')
                             .values_list('ansible_group', flat=True).distinct())),
        'last_sync': _last_sync(),
    })
    return Response({'ok': True, 'data': data})


@api_view(['POST'])
@admin_required
def hosts_sync(request):
    """手动触发一次 inventory 同步。只提交 Celery，不在本请求里连 Ansible。"""
    who = (get_sso_username(request) or 'unknown')[:64]
    try:
        from firewall.tasks.inventory import sync_inventory_task
        sync_inventory_task.delay(initiated_by=who)
    except Exception as exc:
        # broker 不通、worker 没起都会走到这里。要说清"没提交上"，
        # 而不是让人以为"已经同步过了但清单没变"。
        logger.warning('主机清单同步提交失败(API): %s', exc)
        return Response({'ok': False,
                         'error': '同步任务提交失败：%s。请检查 Celery worker 与 Redis 是否在运行。' % exc},
                        status=502)
    return Response({'ok': True, 'data': {
        'submitted': True, 'initiated_by': who,
        'message': '同步任务已提交，稍后刷新查看；执行结果见"执行留痕"。'}})


@api_view(['POST'])
@admin_required
def host_enabled(request, hid):
    """启用/停用一台纳管主机。

    停用只改 enabled 标记，不从清单删除：停用后它退出病毒采集与链路探活，
    也不再出现在服务器运维的主机选项里。这是影响采集范围的动作，所以仅管理员并留审计。
    """
    h = FirewallHost.objects.filter(id=hid).first()
    if h is None:
        return Response({'ok': False, 'error': '主机不存在'}, status=404)
    data = request.data if hasattr(request, 'data') else {}
    raw = data.get('enabled')
    if isinstance(raw, str):
        enabled = raw.strip().lower() in ('1', 'true', 'yes', 'on')
    else:
        enabled = bool(raw)
    if enabled == h.enabled:
        return Response({'ok': True, 'data': _host_row(h),
                         'message': '状态未变：%s 已是%s' % (h.ip, '启用' if enabled else '停用')})
    old_text, new_text = ('启用' if h.enabled else '停用'), ('启用' if enabled else '停用')
    h.enabled = enabled
    h.save(update_fields=['enabled', 'updated_at'])
    try:
        from sysmanage.models import ConfigAuditLog
        ConfigAuditLog.objects.create(
            username=(get_sso_username(request) or 'unknown')[:100],
            key=('HOST_ENABLED.%s' % h.ip)[:128], action='update',
            old_display=old_text, new_display=new_text,
            detail='主机清单：%s %s（%s）' % (new_text, h.hostname or h.ip, h.ip))
    except Exception:
        logger.warning('主机启停审计写入失败（忽略，不影响操作结果）', exc_info=True)
    return Response({'ok': True, 'data': _host_row(h),
                     'message': '已%s %s' % (new_text, h.ip)})
