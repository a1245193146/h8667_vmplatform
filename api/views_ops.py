"""运维分析 API（阶段二）。镜像 opsanalysis/views.py：

- 全程只读；2026-10 起触发分析/排查/发现/登记维护对所有登录用户开放，
  删除登记仍限管理员（与旧视图同一口径）；
- LLM 辅助只读 analysis['llm'] 一个键，绝不动采集数据；防重入/陈旧 running
  标记判定与旧 llm_run 一致。
"""
import logging
import re
import time as time_mod
from urllib.parse import quote

from django.conf import settings
from rest_framework.decorators import api_view
from rest_framework.response import Response

from opsanalysis.models import AnalysisResult, AnalysisTask, ServiceRegistry
from opsanalysis.services import llm as llm_svc
from resize.sso_utils import admin_required, get_sso_username, sso_required

logger = logging.getLogger(__name__)

OP_TYPES = {'shutdown': '关机', 'restart': '重启', 'stop_service': '停止服务'}
WINDOW_CHOICES = (15, 30, 60, 180)


def _valid_ip(ip):
    import ipaddress
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def _iso(dt):
    from django.utils import timezone
    return timezone.localtime(dt).strftime('%Y-%m-%d %H:%M:%S') if dt else ''


def _web_base(host, port=8080):
    host = str(host or '').strip().rstrip('/')
    if not host:
        return ''
    if host.startswith(('http://', 'https://')):
        return host
    return 'http://%s%s' % (host, '' if ':' in host else ':%d' % port)


def _source_urls(svc):
    """登记列表的来源缩略标跳转地址；拿不到安全地址时返回空串。"""
    cfg = getattr(settings, 'OPS_DISCOVERY_CONFIG', {}) or {}

    nginx_url = str(cfg.get('NGINX_WEB_URL') or '').strip().rstrip('/')
    if not nginx_url:
        domain = next((d for d in (svc.domains or [])
                       if d and not str(d).startswith('*.')), '')
        nginx_url = ('http://%s' % domain) if domain else _web_base(cfg.get('NGINX_HOST'))

    jenkins_base = str(cfg.get('JENKINS_WEB_URL') or '').strip().rstrip('/')
    if not jenkins_base:
        jenkins_base = _web_base(cfg.get('JENKINS_HOST'))
    jenkins_url = ''
    job = svc.jenkins_job or next(iter(svc.all_jenkins_jobs), '')
    if jenkins_base:
        parts = [p for p in job.replace('\\', '/').split('/') if p]
        suffix = ''.join('/job/%s' % quote(p, safe='') for p in parts)
        jenkins_url = jenkins_base + (suffix + '/' if suffix else '')

    git_url = str(svc.git_project or '').strip()
    if not re.match(r'^https?://', git_url, re.IGNORECASE):
        ssh = re.match(r'^git@([^:]+):(.+?)(?:\.git)?$', git_url)
        git_url = ('https://%s/%s' % (ssh.group(1), ssh.group(2)) if ssh else '')

    return {
        'Nginx': nginx_url,
        'Supervisor': svc.supervisor_log_url or svc.supervisor_web_url or '',
        'Jenkins': jenkins_url,
        'Git': git_url,
    }


@api_view(['POST'])
@sso_required
def impact_run(request):
    """创建影响分析任务并异步派发（只读采集，不改动目标机）。"""
    data = request.data if hasattr(request, 'data') else {}
    ip = str(data.get('ip') or '').strip()
    op_type = str(data.get('op_type') or 'shutdown')
    os_type = str(data.get('os_type') or '').strip()
    if not _valid_ip(ip):
        return Response({'ok': False, 'error': '请输入合法的服务器 IP。'}, status=400)
    if op_type not in OP_TYPES:
        op_type = 'shutdown'

    task = AnalysisTask.objects.create(
        kind='impact', target=ip,
        params={'op_type': op_type, 'os_type': os_type},
        status='pending', initiated_by=get_sso_username(request) or 'system',
    )
    from opsanalysis.tasks.analysis import run_impact_task
    try:
        run_impact_task.delay(task.id)
    except Exception as exc:
        logger.exception('影响分析任务派发失败 #%s', task.id)
        task.status = 'failed'
        task.error = '任务派发失败（Celery 不可用）：%s' % exc
        task.save(update_fields=['status', 'error'])
        return Response({'ok': False, 'error': task.error}, status=502)
    return Response({'ok': True, 'data': {'id': task.id}})


@api_view(['POST'])
@sso_required
def troubleshoot_run(request):
    """创建故障排查任务并异步派发（只读采集多源信号）。"""
    data = request.data if hasattr(request, 'data') else {}
    service_id = str(data.get('service_id') or '').strip()
    window_min = str(data.get('window_min') or '30').strip()
    window_min = int(window_min) if window_min.isdigit() else 30
    if window_min not in WINDOW_CHOICES:
        window_min = 30
    svc = None
    if service_id.isdigit():
        svc = ServiceRegistry.objects.filter(id=int(service_id)).first()
    if svc is None:
        return Response({'ok': False, 'error': '请选择一个已登记的服务进行排查。'}, status=400)

    task = AnalysisTask.objects.create(
        kind='troubleshoot', target=svc.canonical_name, service=svc,
        params={'service_id': svc.id, 'window_min': window_min},
        status='pending', initiated_by=get_sso_username(request) or 'system',
    )
    from opsanalysis.tasks.analysis import run_troubleshoot_task
    try:
        run_troubleshoot_task.delay(task.id)
    except Exception as exc:
        logger.exception('排查任务派发失败 #%s', task.id)
        task.status = 'failed'
        task.error = '任务派发失败（Celery 不可用）：%s' % exc
        task.save(update_fields=['status', 'error'])
        return Response({'ok': False, 'error': task.error}, status=502)
    return Response({'ok': True, 'data': {'id': task.id}})


@api_view(['GET'])
@sso_required
def task_detail(request, task_id):
    """分析任务详情/轮询：analysis 原样给，前端负责渲染；排查任务附时间线事件。"""
    task = AnalysisTask.objects.filter(id=task_id).first()
    if task is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    result = AnalysisResult.objects.filter(task=task).first()
    timeline = []
    if task.kind == 'troubleshoot' and result:
        timeline = [{
            'kind': e.kind, 'kind_display': e.get_kind_display(),
            'ts': _iso(e.ts), 'source': e.source or '',
            'summary': e.summary or '',
        } for e in task.timeline_events.order_by('ts')]
    return Response({'ok': True, 'data': {
        'id': task.id, 'kind': task.kind,
        'kind_display': task.get_kind_display(),
        'target': task.target, 'status': task.status,
        'status_display': task.get_status_display(),
        'error': task.error or '',
        'initiated_by': task.initiated_by or '',
        'created_at': _iso(task.created_at),
        'finished': task.status in ('success', 'failed'),
        'params': task.params or {},
        'analysis': (result.analysis if result else None),
        'snapshot_brief': None,  # 采集快照体量大，前端需要时再单独开口
        'timeline_events': timeline,
    }})


def _integration(s):
    """与旧页 opsanalysis.views._integration 同口径：四个发现来源的集成徽章。

    git / nginx / supervisor / jenkins 原来就统一拼在一个展示字段里，
    SPA 沿用同一判定，不给第二套口径。
    """
    sources = []
    if (s.domains or s.nginx_access_log or s.nginx_error_log):
        sources.append('Nginx')
    if s.supervisor_program:
        sources.append('Supervisor')
    if s.jenkins_job:
        sources.append('Jenkins')
    if s.git_project:
        sources.append('Git')
    return len(sources), sources


def _clean_lines(value):
    """表单的多行文本或 JSON 数组 → 去空、保序去重的字符串列表。"""
    if value is None:
        return []
    raw = value if isinstance(value, (list, tuple)) else str(value).splitlines()
    out = []
    for item in raw:
        item = str(item or '').strip()
        if item and item not in out:
            out.append(item)
    return out


def _service_form_values(data, instance=None):
    """清洗人工登记表单，返回 (字段字典, 错误文本)。"""
    def supplied(key):
        return key in data

    def text(key, default=''):
        value = data.get(key) if supplied(key) else default
        return str(value or '').strip()

    canonical = text('canonical_name', instance.canonical_name if instance else '')
    if not canonical:
        return None, '应用统一名不能为空。'
    canonical = canonical[:128]
    duplicate = ServiceRegistry.objects.filter(canonical_name=canonical)
    if instance:
        duplicate = duplicate.exclude(pk=instance.pk)
    if duplicate.exists():
        return None, '应用统一名「%s」已被其它记录占用。' % canonical

    port_raw = data.get('port') if supplied('port') else (
        instance.port if instance else None)
    if port_raw in (None, ''):
        port = None
    else:
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            return None, '端口必须是 1–65535 的整数。'
        if not 1 <= port <= 65535:
            return None, '端口必须是 1–65535 的整数。'

    os_type = text('os_type', instance.os_type if instance else 'unknown') or 'unknown'
    if os_type not in ('windows', 'linux', 'unknown'):
        os_type = 'unknown'

    status = text('status', instance.status if instance else 'confirmed')
    if status not in ('candidate', 'confirmed'):
        return None, '人工登记状态只能是待确认或已确认。'

    if supplied('jenkins_jobs'):
        jobs = _clean_lines(data.get('jenkins_jobs'))
    elif instance:
        jobs = list(instance.all_jenkins_jobs)
    else:
        jobs = _clean_lines(data.get('jenkins_job'))
    if supplied('jenkins_job'):
        primary = text('jenkins_job')
        if primary:
            jobs = [primary] + [j for j in jobs if j != primary]
    else:
        primary = jobs[0] if jobs else ''

    def selected_list(key, current):
        return _clean_lines(data.get(key)) if supplied(key) else list(current or [])

    return {
        'canonical_name': canonical,
        'aliases': selected_list('aliases', instance.aliases if instance else []),
        'domains': selected_list('domains', instance.domains if instance else []),
        'server_ips': selected_list('server_ips', instance.server_ips if instance else []),
        'port': port,
        'os_type': os_type,
        'supervisor_program': text(
            'supervisor_program', instance.supervisor_program if instance else '')[:255],
        'supervisor_group': text(
            'supervisor_group', instance.supervisor_group if instance else '')[:255],
        'jenkins_job': primary[:255],
        'jenkins_jobs': [j[:255] for j in jobs],
        'git_project': text('git_project', instance.git_project if instance else '')[:255],
        'nginx_roots': selected_list('nginx_roots', instance.nginx_roots if instance else []),
        'app_log_path': text(
            'app_log_path', instance.app_log_path if instance else '')[:500],
        'nginx_access_log': text(
            'nginx_access_log', instance.nginx_access_log if instance else '')[:500],
        'nginx_error_log': text(
            'nginx_error_log', instance.nginx_error_log if instance else '')[:500],
        'remark': text('remark', instance.remark if instance else ''),
        'status': status,
    }, ''


@api_view(['POST'])
@sso_required
def discover_run(request):
    """手动触发一次只读自动发现（异步）。镜像旧 discover_run：登录用户均可触发。"""
    from opsanalysis.tasks.discovery import run_discover_task
    try:
        run_discover_task.delay(initiated_by=get_sso_username(request) or 'system')
    except Exception as exc:
        return Response({'ok': False, 'error': '自动发现任务提交失败（Celery 不可用）：%s' % exc},
                        status=502)
    return Response({'ok': True, 'data': {
        'message': '自动发现任务已提交（全程只读），完成后刷新本页查看新增候选。'}})


_ORDER_FIELDS = {'canonical_name', 'status', 'updated_at', 'integration'}


@api_view(['GET'])
@sso_required
def services_list(request):
    """服务关联登记列表：集成来源 + 服务端分页/排序。

    排序口径与旧页一致：默认按集成度降序（nginx/supervisor/jenkins/git 命中数），
    同分再按"待确认在前、统一名"排。集成度是 Python 侧算的（跨 JSON 字段，
    数据量有限，整表算完再切页，和旧页同一套做法）。
    """
    qs = ServiceRegistry.objects.all()
    status = (request.GET.get('status') or '').strip()
    q = (request.GET.get('q') or '').strip()
    if status in ('candidate', 'confirmed', 'excluded'):
        qs = qs.filter(status=status)
    else:
        # 默认视图不显示排除墓碑（只在"已排除"筛选下出现）
        qs = qs.exclude(status='excluded')
    if q:
        from django.db.models import Q
        qs = qs.filter(
            Q(canonical_name__icontains=q) | Q(aliases__icontains=q) |
            Q(domains__icontains=q) | Q(server_ips__icontains=q) |
            Q(supervisor_program__icontains=q) | Q(jenkins_job__icontains=q) |
            Q(git_project__icontains=q)
        )

    order = (request.GET.get('order_by') or 'integration').strip()
    if order not in _ORDER_FIELDS:
        order = 'integration'
    desc = (request.GET.get('dir') or 'desc').strip() != 'asc'

    rows = []
    for s in qs:
        score, sources = _integration(s)
        rows.append((s, score, sources))

    def key(x):
        s, score, _ = x
        if order == 'integration':
            return (-score, 0 if s.status == 'candidate' else 1, s.canonical_name or '')
        v = getattr(s, order)
        return (v is None, str(v) if not isinstance(v, (int, float)) else v,
                s.canonical_name or '')

    rows.sort(key=key, reverse=desc and order != 'integration')
    total = len(rows)

    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        page_no = 1
    try:
        page_size = int(request.GET.get('page_size', 30))
    except (TypeError, ValueError):
        page_size = 30
    # page_size=0：不分页取全量（排查页下拉框用；封顶 1000 防失控）
    if page_size == 0:
        page_no, page_size = 1, 1000
    else:
        page_size = min(100, max(10, page_size))
    slice_ = rows[(page_no - 1) * page_size: page_no * page_size]

    items = [{
        'id': s.id, 'canonical_name': s.canonical_name,
        'status': s.status, 'status_display': s.get_status_display(),
        'source': s.source, 'source_display': s.get_source_display(),
        'os_type': s.os_type, 'os_type_display': s.get_os_type_display(),
        'port': s.port,
        'domains': s.domains or [], 'server_ips': s.server_ips or [],
        'aliases': s.aliases or [],
        'supervisor_program': s.supervisor_program or '',
        'supervisor_group': s.supervisor_group or '',
        'jenkins_job': s.jenkins_job or '',
        'jenkins_jobs': s.all_jenkins_jobs,
        'git_project': s.git_project or '',
        'nginx_roots': s.nginx_roots or [],
        'app_log_path': s.app_log_path or '',
        'nginx_access_log': s.nginx_access_log or '',
        'nginx_error_log': s.nginx_error_log or '',
        'confidence': s.confidence or '',
        'association_evidence': s.association_evidence or [],
        'remark': s.remark or '',
        'integration_score': score, 'integration_sources': sources,
        'supervisor_log_urls': s.supervisor_web_urls,
        'source_urls': _source_urls(s),
        'last_online_at': _iso(s.last_online_at),
        'online_ago_text': s.online_ago_text,
        'online_recent': s.online_recent,
        'updated_at': _iso(s.updated_at),
    } for s, score, sources in slice_]
    return Response({'ok': True, 'data': {
        'items': items, 'total': total, 'page': page_no, 'page_size': page_size,
        'candidate_count': ServiceRegistry.objects.filter(status='candidate').count(),
        'confirmed_count': ServiceRegistry.objects.filter(status='confirmed').count(),
        'excluded_count': ServiceRegistry.objects.filter(status='excluded').count(),
    }})


@api_view(['POST'])
@sso_required
def service_create(request):
    """人工新增一条服务登记。来源固定为 manual，后续自动发现不覆盖其字段。"""
    values, error = _service_form_values(request.data if hasattr(request, 'data') else {})
    if error:
        return Response({'ok': False, 'error': error}, status=400)
    values['source'] = 'manual'
    values['confidence'] = '人工登记'
    try:
        svc = ServiceRegistry.objects.create(**values)
    except Exception:
        logger.exception('新增服务登记失败')
        return Response({'ok': False, 'error': '保存失败，请检查唯一名和字段格式。'}, status=400)
    return Response({'ok': True, 'data': {
        'id': svc.pk, 'canonical_name': svc.canonical_name,
        'message': '已新增人工登记「%s」' % svc.canonical_name}})


@api_view(['POST'])
@sso_required
def service_update(request, pk):
    """人工编辑登记：保存后 source=manual，自动发现只读不再覆盖。"""
    svc = ServiceRegistry.objects.filter(pk=pk).first()
    if svc is None:
        return Response({'ok': False, 'error': '登记不存在'}, status=404)
    if svc.status == 'excluded':
        return Response({'ok': False, 'error': '已排除的登记请先恢复，再编辑。'}, status=400)
    values, error = _service_form_values(
        request.data if hasattr(request, 'data') else {}, instance=svc)
    if error:
        return Response({'ok': False, 'error': error}, status=400)
    for field, value in values.items():
        setattr(svc, field, value)
    svc.source = 'manual'
    svc.save()
    return Response({'ok': True, 'data': {
        'id': svc.pk, 'canonical_name': svc.canonical_name,
        'message': '已保存人工登记「%s」' % svc.canonical_name}})


@api_view(['POST'])
@sso_required
def service_confirm(request, pk):
    """候选关联标记为已确认（人工背书）。与旧视图同口径：登录用户即可。"""
    s = ServiceRegistry.objects.filter(pk=pk).first()
    if s is None:
        return Response({'ok': False, 'error': '登记不存在'}, status=404)
    if s.status == 'confirmed':
        return Response({'ok': False, 'error': '该登记已是已确认状态'}, status=400)
    s.status = 'confirmed'
    s.save(update_fields=['status', 'updated_at'])
    return Response({'ok': True, 'data': {'id': s.id, 'status': s.status}})


# ------------------------------------------------------ 合并 / 排除（管理员）

def _union_list(a, b):
    out = [x for x in (a or []) if x]
    for x in (b or []):
        if x and x not in out:
            out.append(x)
    return out


@api_view(['POST'])
@admin_required
def services_merge(request):
    """把 source 登记合并进 target（管理员）。

    自动发现咬合不上的形态（双 git 仓库的前后端、多程序机器上的域名归属）
    由人工合并一次永久解决：列表类字段取并集、单值字段 target 优先空则补，
    source 的统一名进 target 别名，历史排查任务重挂到 target（不丢关联），
    target.source 置 manual——之后自动发现只补空不覆盖（红线）。
    """
    from django.db import transaction
    from django.utils import timezone as dj_tz

    data = request.data if hasattr(request, 'data') else {}
    try:
        source_id = int(data.get('source_id'))
        target_id = int(data.get('target_id'))
    except (TypeError, ValueError):
        return Response({'ok': False, 'error': '参数不合法'}, status=400)
    if source_id == target_id:
        return Response({'ok': False, 'error': '不能与自身合并'}, status=400)
    source = ServiceRegistry.objects.filter(pk=source_id).first()
    target = ServiceRegistry.objects.filter(pk=target_id).first()
    if source is None or target is None:
        return Response({'ok': False, 'error': '登记不存在'}, status=404)
    if source.status == 'excluded' or target.status == 'excluded':
        return Response({'ok': False, 'error': '已排除的登记不参与合并（先恢复再合并）'}, status=400)

    with transaction.atomic():
        source_name = source.canonical_name
        target.aliases = _union_list(
            [a for a in (target.aliases or []) if a != source_name],
            [source_name] + list(source.aliases or []))
        target.domains = _union_list(target.domains, source.domains)
        target.server_ips = _union_list(target.server_ips, source.server_ips)
        target.jenkins_jobs = _union_list(target.jenkins_jobs, source.all_jenkins_jobs)
        for f in ('supervisor_program', 'jenkins_job', 'git_project',
                  'app_log_path', 'nginx_access_log', 'nginx_error_log', 'os_type'):
            if not getattr(target, f) and getattr(source, f):
                setattr(target, f, getattr(source, f))
        if target.port is None and source.port:
            target.port = source.port
        if not target.remark and source.remark:
            target.remark = source.remark
        target.source = 'manual'
        target.confidence = (target.confidence + '\n' if target.confidence else '') + \
            '人工合并(%s)：吸收 #%d %s（%s）' % (
                dj_tz.localtime().strftime('%Y-%m-%d %H:%M'),
                source.pk, source_name, request.META.get('REMOTE_ADDR', ''))
        # 历史排查任务重挂：不重挂会被 source 删除置空，排查历史与登记脱钩
        AnalysisTask.objects.filter(service=source).update(service=target)
        source.delete()
        target.save()

    return Response({'ok': True, 'data': {
        'id': target.pk, 'canonical_name': target.canonical_name,
        'message': '已把 #%d %s 合并进「%s」；别名/域名/IP/Jenkins 任务已并入。' % (
            source_id, source_name, target.canonical_name)}})


@api_view(['POST'])
@admin_required
def service_exclude(request, pk):
    """排除登记（管理员）：置为墓碑状态。与彻底删除的区别：墓碑继续占位，
    下一轮自动发现凡撞上它的任何标识（域名/程序名/job 名）都不再重建——
    "nginx 里没启用的项"删一次就干净了。可随时恢复或彻底删除。"""
    s = ServiceRegistry.objects.filter(pk=pk).first()
    if s is None:
        return Response({'ok': False, 'error': '登记不存在'}, status=404)
    if s.status == 'excluded':
        return Response({'ok': False, 'error': '该登记已是排除状态'}, status=400)
    s.status = 'excluded'
    s.save(update_fields=['status', 'updated_at'])
    return Response({'ok': True, 'data': {
        'id': s.id, 'message': '已排除「%s」：自动发现不再产出与它相关的候选' % s.canonical_name}})


@api_view(['POST'])
@admin_required
def service_restore(request, pk):
    """恢复被排除的登记（管理员）：回到待确认状态。"""
    s = ServiceRegistry.objects.filter(pk=pk).first()
    if s is None:
        return Response({'ok': False, 'error': '登记不存在'}, status=404)
    if s.status != 'excluded':
        return Response({'ok': False, 'error': '该登记不在排除状态'}, status=400)
    s.status = 'candidate'
    s.save(update_fields=['status', 'updated_at'])
    return Response({'ok': True, 'data': {
        'id': s.id, 'message': '已恢复「%s」为待确认' % s.canonical_name}})


@api_view(['POST'])
@admin_required
def service_delete(request, pk):
    """彻底删除登记（管理员）。与"排除"不同：删掉后下一轮自动发现若还能
    发现该应用，会重新生成候选。多数场景应优先用排除。"""
    s = ServiceRegistry.objects.filter(pk=pk).first()
    if s is None:
        return Response({'ok': False, 'error': '登记不存在'}, status=404)
    name = s.canonical_name
    s.delete()
    return Response({'ok': True, 'data': {'message': '已彻底删除「%s」' % name}})


def _llm_stale_seconds():
    cfg = llm_svc.config()
    return (cfg['MAX_BATCHES'] + 1) * cfg['TIMEOUT'] + 60


@api_view(['POST'])
@sso_required
def llm_run(request, task_id):
    """手动触发大模型辅助分析（镜像旧 llm_run 的防重入与陈旧判定）。"""
    task = AnalysisTask.objects.filter(id=task_id).first()
    if task is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    result = AnalysisResult.objects.filter(task=task).first()
    if result is None:
        return Response({'ok': False, 'error': '该任务尚无采集结果，请先完成一次分析再调用模型。'}, status=400)
    if task.status != 'success':
        return Response({'ok': False, 'error': '任务未成功完成（当前状态：%s），无法调用模型辅助分析。'
                         % task.status}, status=400)
    if not llm_svc.enabled():
        return Response({'ok': False, 'error': llm_svc.disabled_reason() or '未启用大模型辅助分析。'},
                        status=503)

    cur = (result.analysis or {}).get('llm') or {}
    if cur.get('status') == 'running':
        stale_after = _llm_stale_seconds()
        try:
            waited = time_mod.time() - float(cur.get('started_epoch') or 0)
        except (TypeError, ValueError):
            waited = stale_after + 1
        if waited < stale_after:
            return Response({'ok': False, 'error': '模型分析正在进行中（已等待 %d 秒），请稍候刷新。'
                             % int(waited)}, status=409)

    from opsanalysis.tasks.llm import run_llm_analysis
    try:
        run_llm_analysis.delay(task.id, get_sso_username(request) or 'system')
    except Exception as exc:
        logger.exception('LLM 分析派发失败 #%s', task.id)
        return Response({'ok': False, 'error': '任务派发失败（Celery 不可用）：%s' % exc}, status=502)
    return Response({'ok': True, 'data': {'submitted': True}})


@api_view(['GET'])
@sso_required
def llm_result(request, task_id):
    """轮询大模型分析状态/结果（镜像旧 api_llm_result）。"""
    task = AnalysisTask.objects.filter(id=task_id).first()
    if task is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    result = AnalysisResult.objects.filter(task=task).first()
    block = ((result.analysis if result else None) or {}).get('llm') or {}
    status = block.get('status') or 'none'
    return Response({'ok': True, 'data': {
        'enabled': llm_svc.enabled(),
        'status': status,
        'finished': status in ('success', 'failed', 'disabled'),
        'text': block.get('text') or '',
        'error': block.get('error') or '',
        'model': block.get('model') or '',
        'latency_ms': block.get('latency_ms') or 0,
        'requested_by': block.get('requested_by') or '',
        'requested_at': block.get('requested_at') or '',
        'finished_at': block.get('finished_at') or '',
        'prompt_version': block.get('prompt_version') or '',
        'batch_count': block.get('batch_count') or 0,
    }})
