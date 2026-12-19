"""SPA 入口：把 frontend/ 构建出的静态产物挂在 /app/（含深链兜底）。

- 登录门与 resize 首页同款（hpjx 跳转式，未登录 302 到 SSO 登录页后回跳）。
  进得了本页，后续 /api/v1 只会遇到"会话过期"一种未登录情形。
- index.html 从本 app 的 static 目录直出（spa/static/spa/index.html），资源走
  staticfiles finder——与全项目"不 collectstatic"的老规矩一致，部署机零 Node 依赖。
- 未构建时返回一页可读的指引而不是 500：新前端是可选增强，没构建不影响旧页面。
"""
import logging
from pathlib import Path

from django.http import HttpResponse

logger = logging.getLogger(__name__)

_INDEX = Path(__file__).resolve().parent / 'static' / 'spa' / 'index.html'


def _serve(request):
    try:
        html = _INDEX.read_text(encoding='utf-8')
    except OSError:
        logger.warning('SPA 入口未构建: %s 不存在', _INDEX)
        return HttpResponse(
            '<!doctype html><meta charset="utf-8"><title>前端未构建</title>'
            '<body style="font-family:system-ui,sans-serif;padding:48px;line-height:1.9;color:#1f2d3d">'
            '<h2 style="margin-top:0">新版前端尚未构建</h2>'
            '<p>在 <code>frontend/</code> 目录执行 '
            '<code>npm install &amp;&amp; npm run build</code>，'
            '产物会输出到 <code>spa/static/spa/</code>，随后刷新本页。</p>'
            '<p>内网离线构建与部署说明见项目根 <code>REBUILD.md</code>。</p>'
            '<p><a href="/">返回旧版页面</a></p></body>',
            status=503, content_type='text/html; charset=utf-8')
    return HttpResponse(html, content_type='text/html; charset=utf-8')


try:
    # 与 resize.views.index 相同的登录门。hpjx 只存在于内网部署环境，
    # 开发机上缺失时退化为无门直出（本地本就无 SSO，便于联调静态资源）。
    from hpjx.hpjx_sso import sso_require_login

    @sso_require_login(sso_verify_type='normal', response_type='html')
    def index(request):
        return _serve(request)
except ImportError:  # pragma: no cover - 开发机无 hpjx 包
    def index(request):
        return _serve(request)
