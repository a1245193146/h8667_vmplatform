"""SPA 路由：/app/ 入口 + 深链兜底（vue-router history 模式刷新不 404）。

静态资源不在本前缀下（构建产物引用 /static/spa/...），所以兜底不会截走资源。
"""
from django.urls import path, re_path

from spa import views

urlpatterns = [
    path('', views.index, name='spa_index'),
    re_path(r'^.+$', views.index, name='spa_deep_link'),
]
