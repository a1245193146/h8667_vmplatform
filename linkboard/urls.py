"""链路看板路由。URL name 一律 lb_ 前缀（项目约定：多 app 共用一个 URLConf，
不带前缀的 name 迟早和别的模块撞车，撞了以后 {% url %} 会静默指到别处去）。"""
from django.urls import path

from linkboard import views

urlpatterns = [
    path('', views.board, name='lb_board'),
    path('api/board/', views.api_board, name='lb_api_board'),
    path('api/probe/', views.probe_now, name='lb_probe_now'),
]
