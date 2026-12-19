"""链路看板视图（红线与其它模块一致）：

- 页面一律读库展示，**绝不**在 GET 请求里现场发起探测：一轮探测要到控制机跑一条脚本，
  最坏情况占住 SSH_TIMEOUT 那么多秒，把它挂在页面加载上等于让每个刷新的人都触发一次远程执行。
- 只有 POST 的"立即探活"按钮才提交 Celery 任务，且带 force=True 跳过节奏闸；
  它仍然只走 linkboard.tasks.probe 那一条通道，因此照样落 ExecLog。
- 载荷只从 lb_api_board 出：首页嵌的是同一块模板、取的是同一个接口，两边算不出两套口径，
  而且多一个人打开首页不会多扫一遍通信关系表。
- 全部视图 @sso_required。探测本身是只读动作（TCP connect），但**它会占用单进程 worker**，
  所以按钮点了要提示"已提交、稍后刷新"，而不是假装立刻有结果。
"""
import logging

from django.contrib import messages
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from linkboard.serializers import build_board
from resize.sso_utils import get_sso_username, sso_required

logger = logging.getLogger(__name__)


@sso_required
def board(request):
    """看板页：拓扑图 + 边缘轮播 + KPI。

    页面本身不带数据：所有数字由前端再取一次 lb_api_board。首页嵌的是同一块，
    若把聚合查询塞进 HTML，等于每一次打开首页都要扫一遍通信关系表。
    """
    return render(request, 'linkboard/board.html')


@sso_required
def api_board(request):
    """看板 JSON（前端 60 秒轮询用，口径与页面完全一致——同一函数产出）。

    载荷里有人工登记的应用名（自由文本，可能写成 `<script>…</script>`）。
    JSON 本身不转义尖括号，靠的就是"浏览器别把它当 HTML 猜"——nosniff 把这层
    保障写明，而不是留给内容嗅探去决定。渲染侧另有一条规矩：只用 textContent。
    """
    resp = JsonResponse(build_board())
    resp['X-Content-Type-Options'] = 'nosniff'
    return resp


@sso_required
@require_POST
def probe_now(request):
    """手动补一轮探活。提交给 Celery，不在本请求里执行。"""
    who = (get_sso_username(request) or 'unknown')[:64]
    try:
        from linkboard.tasks.probe import probe_round_task
        probe_round_task.delay(force=True, initiated_by=who)
    except Exception as exc:
        # broker 不通、worker 没起都会走到这里。要说清是"没提交上"，
        # 而不是让人以为"已经探过了但结果没变"。
        logger.warning('手动探活提交失败: %s', exc)
        messages.error(request, '探活任务提交失败：%s。请检查 Celery worker 与 Redis 是否在运行。' % exc)
        return redirect('lb_board')
    # 成功提示刻意放在 try 之外：写提示本身出错（messages 依赖 session 中间件）
    # 绝不能被当成"提交失败"报出去——那会让人去做一件已经做完的事。
    messages.success(request, '探活任务已提交（触发人 %s）。一轮通常几秒完成，'
                              '页面每 60 秒自动刷新，也可稍后手动刷新。' % who)
    return redirect('lb_board')
