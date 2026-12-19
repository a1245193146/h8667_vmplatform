"""报表管理路由。URL name 一律 rp_ 前缀（与 linkboard 同一条项目约定：
多应用共用一份 URLConf，不带前缀的 name 早晚会和别的模块撞上，
而撞上以后 {% url %} 是静默指错的——页面照样渲染，链接指向别人的模块）。

哪些是 GET、哪些必须是 POST，是这里唯一需要记住的分别：
生成（rp_generate）会投递一条占住单进程 worker 的长任务，所以只收 POST，
CSRF 由中间件管，模板里那条 {% csrf_token %} 不能省；
读（详情/状态/PDF/打印）都可以 GET，它们只读已经落库的那一行。
"""
from django.urls import path

from reports import views

urlpatterns = [
    path('', views.index, name='rp_index'),
    path('generate/', views.generate, name='rp_generate'),
    path('api/status/<int:pk>/', views.status, name='rp_status'),
    path('<int:pk>/', views.detail, name='rp_detail'),
    path('<int:pk>/pdf/', views.pdf, name='rp_pdf'),
    path('<int:pk>/print/', views.preview, name='rp_preview'),
]
