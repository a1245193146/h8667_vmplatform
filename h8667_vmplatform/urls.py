"""
URL configuration for h8667_vmplatform project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/6.0/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import path
from django.urls import include, re_path
from django.views.generic import RedirectView
from resize.views import sso_logout_init


def _to(url):
    """旧模板页 → 新前端。302 而非 301：内网验证期可随时回退（改回 include 顺序即可）。"""
    return RedirectView.as_view(url=url, permanent=False)


# ---------------------------------------------------------------- 收尾收编层
# 旧页面全部功能已迁入 /app/ 新前端（见 REBUILD.md 阶段表），旧路由整段 302 过去。
# 刻意【不】收编、保持原样的三类：
#   /admin/、/logout/（SPA 在用）、/reports/<id>/pdf|print/（SPA 直链；完整六节
#   版式与 PDF 刻意继续由旧端点承担——同一行存档，数字同源）；
#   以及各模块旧 AJAX API（/api/vm-disks/ 等，无害死代码，留着少动一线）。
# 模板文件本身保留在仓库（302 后不可达），验证一个时期后可物理删除。
LEGACY_TO_SPA = [
    path('', _to('/app/')),                                    # 旧首页（链路看板+旧导航）
    re_path(r'^submit/?$', _to('/app/resize')),                # 磁盘扩容提交
    re_path(r'^history/?$', _to('/app/resize')),
    re_path(r'^detail/\d+/?$', _to('/app/resize')),
    re_path(r'^approval/.*$', _to('/app/resize')),
    re_path(r'^domain/.*$', _to('/app/domain')),               # 域名配置（含旧 domain app 入口）
    re_path(r'^serverauth/.*$', _to('/app/tools')),
    re_path(r'^trustsite/.*$', _to('/app/tools')),
    re_path(r'^change/.*$', _to('/app/change')),
    re_path(r'^linkboard/?$', _to('/app/')),                   # 看板页（/api/v1 已接管数据）
    re_path(r'^firewall/.*$', _to('/app/firewall')),           # 含次级页（通信关系/审计/任务/主机详情）
    re_path(r'^antivirus/.*$', _to('/app/antivirus')),
    re_path(r'^serverops/.*$', _to('/app/serverops')),
    re_path(r'^opsanalysis/.*$', _to('/app/opsanalysis')),
    re_path(r'^sysmanage/.*$', _to('/app/sysmanage')),
    re_path(r'^reports/?$', _to('/app/reports')),              # 报表列表页
    re_path(r'^reports/generate/?$', _to('/app/reports')),
    re_path(r'^reports/\d+/?$', _to('/app/reports')),          # 详情页（摘要视图在新前端）
]

urlpatterns = [
    path('admin/', admin.site.urls),
    *LEGACY_TO_SPA,
    # ---------------- 以下为仍由旧视图服务的路由（pdf/print/旧 AJAX API 的兜底 include）----------------
    path('', include('resize.urls')),
    path('domain/', include('domain.urls')),
    path('firewall/', include('firewall.urls')),
    path('antivirus/', include('antivirus.urls')),
    path('opsanalysis/', include('opsanalysis.urls')),
    path('serverops/', include('serverops.urls')),
    path('sysmanage/', include('sysmanage.urls')),
    # 链路看板。前缀不能留空——`path('', include(...))` 会把上面那条首页路由抢走。
    path('linkboard/', include('linkboard.urls')),
    # 报表管理（同一句理由：前缀必须写死，且和 resize 的 '' 抢不得；
    # pdf/print 不在收编层，必须继续由这里的旧视图服务）
    path('reports/', include('reports.urls')),
    # REST API v1（前后端分离重构）：薄接口层，口径委托各 app 既有实现
    path('api/v1/', include('api.urls')),
    # 新版 SPA 入口（/app/）。与旧页面并存：绞杀者式迁移，模块切完一个下线一个
    path('app/', include('spa.urls')),
    # SSO 退出初始化（用户点击退出）
    path('logout/', sso_logout_init, name='sso_logout_init'),
]
