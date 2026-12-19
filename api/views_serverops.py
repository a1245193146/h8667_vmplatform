"""服务器运维 API（阶段二）：控制台引导数据、实时判级、批量任务、流式问答。

- 判级/权限/原因全部服务端重算（镜像 serverops/views.job_run），绝不信前端；
- 问答走 vmp_fast 流式任务 + Redis 缓冲，SSE 端点只做"按序转发"：
  事实源永远是 ChatMessage 表，断流重连会重放缓冲，Redis 不可用退化为查库整段；
- 旧模板页与旧轮询接口保持原样，两套前端读同一批表，口径不分叉。
"""
import json
import logging
import re
import time
import uuid

from django.http import StreamingHttpResponse
from django.utils import timezone
from rest_framework.decorators import api_view
from rest_framework.response import Response

from resize.sso_utils import get_sso_username, is_admin, sso_required
from serverops import views as legacy_views
from serverops.models import ChatMessage, ServerOpsJob
from serverops.services import recipes, runner, tiers
from serverops.tasks import _buf_key, _stream_redis

logger = logging.getLogger(__name__)

MAX_TARGETS = legacy_views.MAX_TARGETS
MAX_COMMAND_LEN = legacy_views.MAX_COMMAND_LEN
TIMEOUT_CHOICES = legacy_views.TIMEOUT_CHOICES
DEFAULT_TIMEOUT = legacy_views.DEFAULT_TIMEOUT
_TARGET_RE = legacy_views._TARGET_RE
CHAT_SESSION_KEY = legacy_views.CHAT_SESSION_KEY


def _fmt(dt):
    return timezone.localtime(dt).strftime('%Y-%m-%d %H:%M:%S') if dt else ''


def _split_targets(values):
    out = []
    for v in values or []:
        for t in re.split(r'[\s,;]+', str(v or '')):
            t = t.strip()
            if t and t not in out:
                out.append(t)
    return out


# ------------------------------------------------------------------ 控制台

@api_view(['GET'])
@sso_required
def console_bootstrap(request):
    """控制台首屏数据：主机清单、inventory、超时档位、速查、LLM 状态。"""
    from opsanalysis.services import llm
    return Response({'ok': True, 'data': {
        'hosts': legacy_views._host_rows(),
        'inventories': {
            'windows': legacy_views._inventory_for('windows'),
            'linux': legacy_views._inventory_for('linux'),
        },
        'timeouts': list(TIMEOUT_CHOICES),
        'default_timeout': DEFAULT_TIMEOUT,
        'max_targets': MAX_TARGETS,
        'modes': dict(ServerOpsJob.MODES),
        'recipes': {
            'windows': [list(x) for x in recipes.WINDOWS],
            'linux': [list(x) for x in recipes.LINUX],
        },
        'llm': {
            'enabled': llm.enabled(),
            'reason': llm.disabled_reason(),
            'model': (llm.config() or {}).get('MODEL', ''),
        },
        'is_admin': is_admin(request),
    }})


@api_view(['GET'])
@sso_required
def hosts_linux(request):
    """补齐 Linux 主机清单（异步调用，不阻塞首屏）。

    背景：主机多选的默认选项来自 FirewallHost 主机资产表，而 inventory 同步只收
    `[windows]` 组——Linux 机器全部只存在于控制机的另一个 inventory 配置文件里，
    不补这一腿，选择框就永远只显示 Windows。首次调用要 SSH 到控制机读
    inventory（进程内缓存，之后零开销），故独立成端点由前端挂载后异步拉取。
    """
    from opsanalysis.services import sync
    try:
        inv = legacy_views._inventory_for('linux')
        names = sorted(sync.inventory_hosts(inv) or [])
    except Exception as exc:
        logger.warning('读取 Linux inventory 失败: %s', exc)
        return Response({'ok': False, 'error': '读取 Linux 主机清单失败：%s' % exc}, status=502)
    # 资产表里已有的（按 IP 或主机名撞上的）不再重复出现
    known = {h['ip'] for h in legacy_views._host_rows()}
    known |= {h.get('hostname') or '' for h in legacy_views._host_rows()}
    items = [{'ip': n, 'hostname': '', 'os_version': '', 'department': '',
              'is_online': None, 'os_guess': 'linux'}
             for n in names if n and n not in known]
    return Response({'ok': True, 'data': {'items': items, 'total': len(items)}})


@api_view(['POST'])
@sso_required
def classify(request):
    """实时判级（镜像旧 api_classify：只判级不执行，任何登录用户可用）。"""
    data = request.data if hasattr(request, 'data') else {}
    command = str(data.get('command') or '').strip()
    targets = _split_targets(data.get('targets') or [])
    targets = [t for t in targets if _TARGET_RE.match(t)][:MAX_TARGETS]
    os_type = str(data.get('os_type') or '')
    mode = str(data.get('mode') or '')

    res = tiers.classify(command, targets=targets, os_type=os_type, mode=mode)
    res['admin_required'] = bool(res.get('needs_admin'))
    res['is_admin'] = is_admin(request)
    res['allowed'] = (not res.get('needs_admin')) or is_admin(request)
    res['target_count'] = len(targets)
    if command and targets and os_type in ('windows', 'linux'):
        try:
            stub = ServerOpsJob(
                os_type=os_type,
                mode=('shell' if os_type == 'linux' else (mode or 'powershell')),
                command=command, inventory=legacy_views._inventory_for(os_type),
                become=bool(data.get('become')) and os_type == 'linux',
            )
            res['resolved_command'] = runner.build_command(stub, targets)
        except Exception:
            logger.warning('判级接口回显命令串失败（忽略）', exc_info=True)
            res['resolved_command'] = ''
    else:
        res['resolved_command'] = ''
    return Response({'ok': True, 'data': res})


# ------------------------------------------------------------------ 批量任务

def _job_row(j, full=False):
    row = {
        'id': j.id,
        'os_type': j.os_type,
        'mode': j.get_mode_display(),
        'command': j.command,
        'tier': j.tier,
        'status': j.status,
        'status_display': j.get_status_display(),
        'target_count': j.target_count,
        'ok_count': j.ok_count,
        'failed_count': j.failed_count,
        'unreachable_count': j.unreachable_count,
        'skipped_count': j.skipped_count,
        'created_by': j.created_by,
        'created_at': _fmt(j.created_at),
        'finished_at': _fmt(j.finished_at),
        'error': (j.error or '')[:500],
    }
    if full:
        row.update({
            'targets': j.targets or [],
            'canary': j.canary or '',
            'reason': j.reason or '',
            'become': bool(j.become),
            'timeout_sec': j.timeout_sec,
            'resolved_command': j.resolved_command or '',
            'tier_detail': j.tier_detail or {},
        })
    return row


@api_view(['POST'])
@sso_required
def job_create(request):
    """提交批量执行。判级/权限/原因/灰度全部在此重算（镜像 job_run），不信前端。"""
    data = request.data if hasattr(request, 'data') else {}
    command = str(data.get('command') or '').strip()
    targets = _split_targets(data.get('targets') or [])
    os_type = str(data.get('os_type') or '').strip()
    mode = str(data.get('mode') or '').strip()
    become = bool(data.get('become'))
    canary = str(data.get('canary') or '').strip()
    reason = str(data.get('reason') or '').strip()
    try:
        timeout_sec = int(data.get('timeout_sec') or DEFAULT_TIMEOUT)
    except (TypeError, ValueError):
        timeout_sec = DEFAULT_TIMEOUT

    if not command:
        return Response({'ok': False, 'error': '命令不能为空。'}, status=400)
    if len(command) > MAX_COMMAND_LEN:
        return Response({'ok': False, 'error': '命令过长（%d 字符，上限 %d）。请拆成多次下发。'
                        % (len(command), MAX_COMMAND_LEN)}, status=400)
    bad = [t for t in targets if not _TARGET_RE.match(t)]
    if bad:
        return Response({'ok': False, 'error': '这些主机标识含非法字符，已拒绝：%s'
                        % '、'.join(bad[:10])}, status=400)
    if not targets:
        return Response({'ok': False, 'error': '请至少选择一台目标主机。'}, status=400)
    if len(targets) > MAX_TARGETS:
        return Response({'ok': False, 'error': '一次最多下发 %d 台（本次 %d 台）。请分批执行。'
                        % (MAX_TARGETS, len(targets))}, status=400)
    if os_type not in ('windows', 'linux'):
        return Response({'ok': False, 'error': '请选择目标系统类型（Windows / Linux）。'}, status=400)
    mode = 'shell' if os_type == 'linux' else (mode if mode in ('powershell', 'win_cmd') else 'powershell')
    if become and os_type == 'windows':
        return Response({'ok': False, 'error': 'Windows 不走 sudo/become：请取消勾选"提权执行"。'},
                        status=400)

    cls = tiers.classify(command, targets=targets, os_type=os_type, mode=mode)
    tier = cls['tier']
    username = get_sso_username(request) or 'system'

    if cls['needs_admin'] and not is_admin(request):
        return Response({'ok': False, 'error': '这条命令判定为 %s（%s），需要"兼职信息化管理员"角色才能执行。'
                         '当前账号：%s。只读命令（L1）任何登录用户都可以执行。'
                         % (tier, cls['label'], username)}, status=403)
    if cls['needs_reason'] and len(reason) < 4:
        return Response({'ok': False, 'error': '%s 级命令必须填写执行原因（至少 4 个字）。'
                         '这条原因会随命令一起进留痕，事后追溯全靠它。' % tier}, status=400)
    if canary and canary not in targets:
        return Response({'ok': False, 'error': '灰度主机 %s 不在本次目标清单里。' % canary}, status=400)
    if timeout_sec not in TIMEOUT_CHOICES:
        timeout_sec = DEFAULT_TIMEOUT

    job = ServerOpsJob.objects.create(
        os_type=os_type, mode=mode, command=command, tier=tier,
        tier_detail=cls, targets=targets, inventory=legacy_views._inventory_for(os_type),
        become=become, canary=canary, status='pending', created_by=username,
        reason=reason, timeout_sec=timeout_sec,
    )
    # 实际下发的命令串在下发【之前】就落库（与旧 job_run 同一条纪律）
    try:
        job.resolved_command = runner.build_command(job, targets)
        job.save(update_fields=['resolved_command'])
    except Exception:
        logger.exception('生成 resolved_command 失败（job #%s）', job.pk)

    from serverops.tasks import run_serverops_job
    try:
        run_serverops_job.delay(job.id)
    except Exception as exc:
        logger.exception('派发 serverops 任务失败（job #%s）', job.pk)
        job.status = 'failed'
        job.error = ('任务派发失败（Celery 不可用）：%s: %s。命令【未下发】到任何主机。'
                     % (type(exc).__name__, exc))[:4000]
        job.finished_at = timezone.now()
        job.save(update_fields=['status', 'error', 'finished_at'])
        return Response({'ok': False, 'error': '任务派发失败，命令未下发：%s' % exc, 'id': job.id},
                        status=502)
    return Response({'ok': True, 'data': {'id': job.id, 'tier': tier}})


@api_view(['GET'])
@sso_required
def jobs_list(request):
    qs = ServerOpsJob.objects.all()
    f_tier = (request.GET.get('tier') or '').strip()
    f_status = (request.GET.get('status') or '').strip()
    f_q = (request.GET.get('q') or '').strip()
    if f_tier in ('L1', 'L2', 'L3'):
        qs = qs.filter(tier=f_tier)
    if f_status == 'not_success':
        qs = qs.filter(status__in=('failed', 'partial', 'aborted'))
    elif f_status:
        qs = qs.filter(status=f_status)
    if f_q:
        qs = qs.filter(command__icontains=f_q)
    try:
        page_no = max(1, int(request.GET.get('page', 1)))
    except ValueError:
        page_no = 1
    page_size = 20
    rows = list(qs.order_by('-id')[(page_no - 1) * page_size: page_no * page_size])
    return Response({'ok': True, 'data': {
        'items': [_job_row(j) for j in rows],
        'total': qs.count(), 'page': page_no, 'page_size': page_size,
    }})


@api_view(['GET'])
@sso_required
def job_detail(request, pk):
    """单次执行完整交代：逐台结果一律全量展开（不做"只看失败"的默认筛选）。"""
    j = ServerOpsJob.objects.filter(pk=pk).first()
    if j is None:
        return Response({'ok': False, 'error': '任务不存在'}, status=404)
    results = [{
        'host': r.host, 'phase': r.phase, 'phase_display': r.get_phase_display(),
        'status': r.status, 'status_display': r.get_status_display(),
        'rc': r.rc, 'stdout': r.stdout or '', 'stderr': r.stderr or '',
        'msg': r.msg or '', 'truncated': r.truncated, 'duration_ms': r.duration_ms,
    } for r in j.host_results.all()]
    return Response({'ok': True, 'data': {
        'job': _job_row(j, full=True),
        'results': results,
        'finished': j.finished,
    }})


# ------------------------------------------------------------------ 运维问答（SSE）

def _chat_sid(request):
    """与旧控制台同一把会话钥匙：存 Django session，"新会话"时重置。
    新旧两个前端共用会话历史，换页面不丢上下文。"""
    try:
        sid = request.session.get(CHAT_SESSION_KEY) or ''
    except Exception:
        sid = ''
    if not sid:
        sid = uuid.uuid4().hex[:12]
        try:
            request.session[CHAT_SESSION_KEY] = sid
            request.session.modified = True
        except Exception:
            pass
    return sid


def _msg_row(m):
    return {
        'id': m.pk, 'role': m.role, 'content': m.content or '',
        'status': m.status, 'error': m.error or '', 'model': m.model or '',
        'latency_ms': m.latency_ms, 'os_type': m.os_type or '', 'host': m.host or '',
        'created_at': _fmt(m.created_at),
    }


@api_view(['GET'])
@sso_required
def chat_messages(request):
    """当前会话最近消息（首屏回放）。pending 的 assistant 行前端会自动接 SSE 续流。"""
    sid = _chat_sid(request)
    rows = list(ChatMessage.objects.filter(session=sid).order_by('-id')[:60])[::-1]
    return Response({'ok': True, 'data': {
        'items': [_msg_row(m) for m in rows], 'session': sid,
    }})


@api_view(['POST'])
@sso_required
def chat_reset(request):
    """开启新会话：只换会话钥匙，旧记录仍在库里可查（问答历史页）。"""
    try:
        request.session[CHAT_SESSION_KEY] = uuid.uuid4().hex[:12]
        request.session.modified = True
    except Exception:
        pass
    return Response({'ok': True, 'data': {'session': request.session.get(CHAT_SESSION_KEY) or ''}})


@api_view(['POST'])
@sso_required
def chat_send(request):
    """提一个问题：落 user + pending assistant 两行，派发【流式】任务，立刻返回。"""
    data = request.data if hasattr(request, 'data') else {}
    content = str(data.get('content') or '').strip()
    if not content:
        return Response({'ok': False, 'error': '问题不能为空'}, status=400)
    if len(content) > 8000:
        return Response({'ok': False, 'error': '问题过长（上限 8000 字符）'}, status=400)

    from opsanalysis.services import llm
    if not llm.enabled():
        return Response({'ok': False,
                         'error': '大模型未启用：%s' % (llm.disabled_reason() or '')}, status=503)

    sid = _chat_sid(request)
    who = get_sso_username(request) or 'system'
    os_type = str(data.get('os_type') or '').strip()
    if os_type not in ('windows', 'linux'):
        os_type = ''
    host = str(data.get('host') or '').strip()[:128]

    ChatMessage.objects.create(session=sid, role='user', content=content,
                               status='done', os_type=os_type, host=host, created_by=who)
    reply = ChatMessage.objects.create(session=sid, role='assistant', content='',
                                       status='pending', os_type=os_type, host=host,
                                       created_by=who)
    dispatch_error = ''
    try:
        from serverops.tasks import run_chat_reply_stream
        run_chat_reply_stream.delay(reply.id)
    except Exception as exc:
        logger.exception('派发流式问答任务失败')
        reply.status = 'failed'
        reply.ok = False
        reply.error = '任务派发失败（Celery 不可用）：%s: %s' % (type(exc).__name__, exc)
        reply.save(update_fields=['status', 'ok', 'error'])
        dispatch_error = reply.error
    return Response({'ok': True, 'data': {'id': reply.id, 'session': sid,
                                          'dispatch_error': dispatch_error}})


def _sse(event, data):
    return 'event: %s\ndata: %s\n\n' % (event, json.dumps(data, ensure_ascii=False))


@sso_required
def chat_stream(request, pk):
    """问答 SSE 通道：按序转发 Redis 缓冲里的增量；断流重连重放全部缓冲。

    事实源是 ChatMessage 表：
    - 消息已完成（刷新/晚到）→ 整段 content 一次给齐再发 done；
    - Redis 不可用 → 退化为 0.5s 查库，完成时整段给出（不丢结果，只丢打字机）。
    """
    msg = ChatMessage.objects.filter(pk=pk).first()
    if msg is None:
        resp = StreamingHttpResponse(
            iter([_sse('done', {'ok': False, 'error': '消息不存在', 'model': '', 'latency_ms': 0})]),
            content_type='text/event-stream')
        resp['Cache-Control'] = 'no-cache'
        resp['X-Accel-Buffering'] = 'no'
        return resp

    def gen():
        yield _sse('meta', {'id': msg.pk, 'status': msg.status, 'model': msg.model or ''})
        r = _stream_redis()
        key = _buf_key(msg.pk)
        idx = 0
        idle = 0
        deadline = time.time() + 20 * 60

        fresh = ChatMessage.objects.filter(pk=msg.pk).first()
        if fresh is not None and fresh.status != 'pending':
            yield _sse('delta', {'text': fresh.content or ''})
            yield _sse('done', {'ok': fresh.ok, 'error': fresh.error or '',
                                'model': fresh.model or '', 'latency_ms': fresh.latency_ms,
                                'status': fresh.status})
            return

        while time.time() < deadline:
            items = []
            if r is not None:
                try:
                    items = r.lrange(key, idx, -1) or []
                except Exception:
                    logger.warning('问答 SSE 读缓冲失败，退化为查库', exc_info=True)
                    r = None
                    items = []
            got = bool(items)
            for raw in items:
                idx += 1
                try:
                    ev = json.loads(raw)
                except (TypeError, ValueError):
                    continue
                t = ev.get('t')
                if t == 'delta':
                    yield _sse('delta', {'text': ev.get('text') or ''})
                elif t == 'think':
                    yield _sse('think', {'chars': ev.get('chars') or 0})
                elif t == 'done':
                    yield _sse('done', {'ok': bool(ev.get('ok')), 'error': ev.get('error') or '',
                                        'model': ev.get('model') or '',
                                        'latency_ms': ev.get('latency_ms') or 0})
                    return
            if not got:
                fresh = ChatMessage.objects.filter(pk=msg.pk).only(
                    'status', 'content', 'ok', 'error', 'model', 'latency_ms').first()
                if fresh is not None and fresh.status != 'pending':
                    # 走到这说明缓冲里没有 done 标记（Redis 中途挂/任务走了非流式通道）
                    yield _sse('delta', {'text': fresh.content or ''})
                    yield _sse('done', {'ok': fresh.ok, 'error': fresh.error or '',
                                        'model': fresh.model or '',
                                        'latency_ms': fresh.latency_ms, 'status': fresh.status})
                    return
                idle += 1
                if idle % 12 == 0:
                    yield ': keepalive\n\n'
                time.sleep(0.4)
            else:
                idle = 0
        yield _sse('done', {'ok': False,
                            'error': '等待超时（20 分钟）。任务可能仍在排队，稍后刷新页面查看。',
                            'model': '', 'latency_ms': 0})

    resp = StreamingHttpResponse(gen(), content_type='text/event-stream')
    resp['Cache-Control'] = 'no-cache'
    resp['X-Accel-Buffering'] = 'no'
    return resp
