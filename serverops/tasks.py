"""服务器运维模块的 Celery 任务。

为什么必须异步：批量下发几十台机器（Windows 走 WinRM，握手就很慢）动辄几分钟，
而 nginx 的读超时远小于此；大模型是思考型（Qwen3 系），单次问答 10~60s。
两者都只能"提交 → 轮询"，不能在 HTTP 请求里同步等。

注意 Celery 是 -P solo 单 worker：一个长任务会独占整个 worker。故这里对
超时上限做了硬约束（TIMEOUT_CHOICES 最大 1800s），并且在任务里绝不重试——
重试一条 `rm -rf` 是不可接受的。
"""
import logging

from celery import shared_task

logger = logging.getLogger(__name__)

# 任务级的硬超时上限，与 views.TIMEOUT_CHOICES 的最大值保持一致
MAX_TIMEOUT_SEC = 1800


@shared_task(name='serverops.run_job')
def run_serverops_job(job_id):
    """执行一次批量下发。任何异常都吞在任务里并落到 job.error，绝不向上抛。

    不声明 autoretry：这条任务下发的是【真实的变更命令】，"失败自动重试"
    意味着可能把同一条 rm/restart 再跑一遍。要看结果就去看逐台明细。
    """
    from django.utils import timezone

    from serverops.models import ServerOpsJob
    from serverops.services import runner

    job = ServerOpsJob.objects.filter(pk=job_id).first()
    if not job:
        logger.warning('serverops 任务不存在: %s', job_id)
        return {'ok': False, 'error': '任务不存在'}
    if job.status != 'pending':
        # 双投递/重复点击时挡一下：已经在跑或已跑完的，不能再跑一遍
        logger.warning('serverops 任务 #%s 状态为 %s，跳过重复执行', job.pk, job.status)
        return {'ok': False, 'error': '任务状态为 %s，未重复执行' % job.status}

    try:
        runner.execute_job(job)
    except Exception as exc:
        logger.exception('serverops 任务 #%s 执行异常', job.pk)
        job.status = 'failed'
        job.error = ('任务执行异常：%s: %s' % (type(exc).__name__, exc))[:4000]
        job.finished_at = timezone.now()
        job.save(update_fields=['status', 'error', 'finished_at'])
    return {'ok': job.status in ('success', 'partial'), 'status': job.status,
            'ok_count': job.ok_count, 'failed_count': job.failed_count}


@shared_task(name='serverops.chat_reply')
def run_chat_reply(message_id):
    """生成一条问答回复。message_id 指向那条 status='pending' 的 assistant 行。

    模型不可用/超时/返回空串，一律写成 ok=False + 可读 error 落在同一条记录上，
    页面上直接显示原因——不能让它一直转圈，也不能假装成功。
    """
    from serverops.models import ChatMessage
    from serverops.services import chat

    msg = ChatMessage.objects.filter(pk=message_id).first()
    if not msg:
        logger.warning('serverops 问答消息不存在: %s', message_id)
        return {'ok': False, 'error': '消息不存在'}

    prior = list(ChatMessage.objects.filter(session=msg.session, id__lt=msg.id)
                 .order_by('id'))
    question = ''
    history = prior
    for m in reversed(prior):
        if m.role == 'user':
            question = m.content or ''
            history = prior[:prior.index(m)]
            break

    res = chat.ask(question, os_type=msg.os_type, host=msg.host, history=history)
    msg.content = res.get('text') or ''
    msg.ok = bool(res.get('ok'))
    msg.error = (res.get('error') or '')[:2000]
    msg.model = (res.get('model') or '')[:128]
    msg.latency_ms = int(res.get('latency_ms') or 0)
    msg.status = 'done' if msg.ok else 'failed'
    msg.save(update_fields=['content', 'ok', 'error', 'model', 'latency_ms', 'status'])
    return {'ok': msg.ok, 'error': msg.error}


def _stream_redis():
    """问答流式通道用的 Redis 连接。复用 Celery broker 那台 Redis：
    key 带 vmp:chat: 前缀、15 分钟 TTL，不会与队列互扰。任何失败返回 None——
    Redis 挂了问答照样完成落库，只是前端退化为整段出现（SSE 端点有 DB 兜底）。"""
    try:
        import redis as redis_mod
        from django.conf import settings
        return redis_mod.Redis.from_url(settings.CELERY_BROKER_URL,
                                        socket_connect_timeout=3, socket_timeout=3)
    except Exception:
        logger.warning('问答流式 Redis 初始化失败（退化整段返回）', exc_info=True)
        return None


def _buf_key(message_id):
    return 'vmp:chat:buf:%s' % message_id


@shared_task(name='serverops.chat_reply_stream')
def run_chat_reply_stream(message_id):
    """流式生成一条问答回复：增量推到 Redis 列表，SSE 端点按序读给前端。

    与 run_chat_reply 落库口径完全一致（content/ok/error/model/latency_ms/status
    六字段、done/failed 判定），Redis 只是转发通道不是事实源——事实只写在
    ChatMessage 表里，断流重连/页面刷新后 SSE 端点会重放缓冲或整段兜底。
    队列：vmp_fast（见 settings.CELERY_TASK_ROUTES），与批量执行互不阻塞。
    """
    import json as _json

    from serverops.models import ChatMessage
    from serverops.services import chat

    msg = ChatMessage.objects.filter(pk=message_id).first()
    if not msg:
        logger.warning('serverops 流式问答消息不存在: %s', message_id)
        return {'ok': False, 'error': '消息不存在'}

    prior = list(ChatMessage.objects.filter(session=msg.session, id__lt=msg.id)
                 .order_by('id'))
    question = ''
    history = prior
    for m in reversed(prior):
        if m.role == 'user':
            question = m.content or ''
            history = prior[:prior.index(m)]
            break

    r = _stream_redis()
    key = _buf_key(message_id)

    def push(obj):
        if r is None:
            return
        try:
            r.rpush(key, _json.dumps(obj, ensure_ascii=False))
            r.expire(key, 900)
        except Exception:
            logger.warning('问答流式缓冲写入失败（继续生成，不影响落库）', exc_info=True)

    final = None
    try:
        for ev in chat.ask_stream(question, os_type=msg.os_type, host=msg.host,
                                  history=history):
            if ev.get('type') == 'done':
                final = ev
                break
            push({'t': ev.get('type'), 'text': ev.get('text') or '',
                  'chars': ev.get('chars') or 0})
    except Exception as exc:
        logger.exception('serverops 流式问答 #%s 执行异常', message_id)
        final = {'ok': False, 'text': '', 'model': '', 'latency_ms': 0,
                 'error': '任务执行异常：%s: %s' % (type(exc).__name__, exc)}
    if final is None:
        final = {'ok': False, 'text': '', 'model': '', 'latency_ms': 0,
                 'error': '模型通道未返回结果'}

    msg.content = final.get('text') or ''
    msg.ok = bool(final.get('ok'))
    msg.error = (final.get('error') or '')[:2000]
    msg.model = (final.get('model') or '')[:128]
    msg.latency_ms = int(final.get('latency_ms') or 0)
    msg.status = 'done' if msg.ok else 'failed'
    msg.save(update_fields=['content', 'ok', 'error', 'model', 'latency_ms', 'status'])
    push({'t': 'done', 'ok': msg.ok, 'error': msg.error,
          'model': msg.model, 'latency_ms': msg.latency_ms})
    return {'ok': msg.ok, 'error': msg.error}
