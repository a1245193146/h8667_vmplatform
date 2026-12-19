"""REST API v1（前后端分离重构 · 阶段一）。

约定：
- 统一响应包 {ok, data} / {ok, error}；HTTP 状态码照常（403/404/502）。
- 鉴权沿用 resize.sso_utils：SSO 中间件把身份注入 request.SsoUserInfo。
  /app/ 入口已做跳转式登录，运行中 API 遇到的 403 只会是被网关踢下线
  （会话过期），前端据此提示刷新重登，不自己实现登录流。
- 本层不重复任何业务口径：看板载荷直接复用 linkboard.serializers.build_board，
  新旧两个页面读同一个函数，算不出两套数。新增接口时同样只委托既有
  services/serializers，禁止在这里写查询口径。
"""
import logging

from rest_framework.decorators import api_view
from rest_framework.response import Response

from linkboard.serializers import build_board
from resize.sso_utils import get_sso_user, get_sso_username, is_admin, sso_required

logger = logging.getLogger(__name__)


@api_view(['GET'])
@sso_required
def me(request):
    """当前登录人：姓名 + 是否管理员。前端启动时调一次，用于导航与按钮显隐。"""
    info = get_sso_user(request) or {}
    return Response({'ok': True, 'data': {
        'username': get_sso_username(request) or '',
        'account': info.get('samaccountname', ''),
        'is_admin': is_admin(request),
    }})


@api_view(['GET'])
@sso_required
def linkboard_board(request):
    """链路看板载荷（与旧版 lb_api_board 同一函数产出，前端 60 秒轮询）。

    载荷里有人工登记的应用名（自由文本）。JSON 不转义尖括号，靠 nosniff
    声明"别拿它当 HTML 猜"——与旧接口同一条防线；前端渲染只用 textContent。
    """
    resp = Response({'ok': True, 'data': build_board()})
    resp['X-Content-Type-Options'] = 'nosniff'
    return resp


@api_view(['POST'])
@sso_required
def linkboard_probe_now(request):
    """手动补一轮探活。只提交 Celery，不在本请求里执行（与旧按钮同一通道，
    照样落 ExecLog）。返回 JSON 而不是 redirect+messages——SPA 没有 Django
    的 messages 框架可依赖。"""
    who = (get_sso_username(request) or 'unknown')[:64]
    try:
        from linkboard.tasks.probe import probe_round_task
        probe_round_task.delay(force=True, initiated_by=who)
    except Exception as exc:
        # broker 不通、worker 没起都会走到这里。要说清"没提交上"，
        # 而不是让人以为"已经探过了但结果没变"。
        logger.warning('手动探活提交失败(API): %s', exc)
        return Response({'ok': False,
                         'error': '探活任务提交失败：%s。请检查 Celery worker 与 Redis 是否在运行。' % exc},
                        status=502)
    return Response({'ok': True, 'data': {'submitted': True, 'initiated_by': who}})
