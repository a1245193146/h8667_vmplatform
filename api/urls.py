"""API v1 路由。挂在 /api/v1/，按资源组织；name 统一 api_ 前缀防多 app 撞名。"""
from django.urls import path

from api import (views, views_admin, views_hosts, views_ops, views_resize,
                 views_secops, views_serverops)

urlpatterns = [
    path('me/', views.me, name='api_me'),
    path('linkboard/board/', views.linkboard_board, name='api_linkboard_board'),
    path('linkboard/probe-now/', views.linkboard_probe_now, name='api_linkboard_probe_now'),

    # 磁盘扩容（阶段二）
    path('resize/vm-disks/', views_resize.vm_disks, name='api_resize_vm_disks'),
    path('resize/tasks/', views_resize.task_create, name='api_resize_task_create'),
    path('resize/tasks/list/', views_resize.tasks_list, name='api_resize_tasks_list'),
    path('resize/tasks/<int:task_id>/', views_resize.task_detail, name='api_resize_task_detail'),
    path('resize/approvals/', views_resize.approvals_list, name='api_resize_approvals'),
    path('resize/pending-counts/', views_resize.pending_counts, name='api_resize_pending_counts'),
    path('resize/approvals/<int:task_id>/approve/', views_resize.approval_approve,
         name='api_resize_approve'),
    path('resize/approvals/<int:task_id>/reject/', views_resize.approval_reject,
         name='api_resize_reject'),

    # resize 子功能（收尾阶段）：域名 / 服务器授权 / 变更登记
    # （受信任站点接口已随功能下线于 2026-12 删除）
    path('resize/domain/', views_resize.domain_submit, name='api_resize_domain_submit'),
    path('resize/domain/list/', views_resize.domain_list, name='api_resize_domain_list'),
    path('resize/domain/<int:task_id>/', views_resize.domain_detail,
         name='api_resize_domain_detail'),
    path('resize/domain/approvals/', views_resize.domain_approvals,
         name='api_resize_domain_approvals'),
    path('resize/domain/<int:task_id>/approve/', views_resize.domain_approve,
         name='api_resize_domain_approve'),
    path('resize/domain/<int:task_id>/reject/', views_resize.domain_reject,
         name='api_resize_domain_reject'),
    path('resize/serverauth/', views_resize.serverauth_submit, name='api_resize_serverauth'),
    path('resize/serverauth/list/', views_resize.serverauth_list, name='api_resize_serverauth_list'),
    path('resize/change/', views_resize.change_submit, name='api_resize_change_submit'),
    path('resize/change/list/', views_resize.change_list, name='api_resize_change_list'),

    # 服务器运维（阶段二）：控制台 / 批量任务 / 流式问答
    path('serverops/bootstrap/', views_serverops.console_bootstrap, name='api_sops_bootstrap'),
    path('serverops/hosts-linux/', views_serverops.hosts_linux, name='api_sops_hosts_linux'),
    path('serverops/classify/', views_serverops.classify, name='api_sops_classify'),
    path('serverops/jobs/', views_serverops.job_create, name='api_sops_job_create'),
    path('serverops/jobs/list/', views_serverops.jobs_list, name='api_sops_jobs_list'),
    path('serverops/jobs/<int:pk>/', views_serverops.job_detail, name='api_sops_job_detail'),
    path('serverops/chat/messages/', views_serverops.chat_messages, name='api_sops_chat_messages'),
    path('serverops/chat/reset/', views_serverops.chat_reset, name='api_sops_chat_reset'),
    path('serverops/chat/send/', views_serverops.chat_send, name='api_sops_chat_send'),
    # SSE 通道（普通 Django 视图，非 DRF：流式响应不需要内容协商）
    path('serverops/chat/stream/<int:pk>/', views_serverops.chat_stream,
         name='api_sops_chat_stream'),

    # 运维分析（阶段二）
    path('opsanalysis/impact/', views_ops.impact_run, name='api_ops_impact_run'),
    path('opsanalysis/troubleshoot/', views_ops.troubleshoot_run, name='api_ops_ts_run'),
    path('opsanalysis/tasks/<int:task_id>/', views_ops.task_detail, name='api_ops_task_detail'),
    path('opsanalysis/services/', views_ops.services_list, name='api_ops_services'),
    path('opsanalysis/services/create/', views_ops.service_create,
         name='api_ops_service_create'),
    path('opsanalysis/services/merge/', views_ops.services_merge, name='api_ops_services_merge'),
    path('opsanalysis/services/<int:pk>/update/', views_ops.service_update,
         name='api_ops_service_update'),
    path('opsanalysis/services/<int:pk>/confirm/', views_ops.service_confirm,
         name='api_ops_service_confirm'),
    path('opsanalysis/services/<int:pk>/exclude/', views_ops.service_exclude,
         name='api_ops_service_exclude'),
    path('opsanalysis/services/<int:pk>/restore/', views_ops.service_restore,
         name='api_ops_service_restore'),
    path('opsanalysis/services/<int:pk>/delete/', views_ops.service_delete,
         name='api_ops_service_delete'),
    path('opsanalysis/discover/', views_ops.discover_run, name='api_ops_discover'),
    path('opsanalysis/llm/<int:task_id>/', views_ops.llm_run, name='api_ops_llm_run'),
    path('opsanalysis/llm/<int:task_id>/result/', views_ops.llm_result, name='api_ops_llm_result'),

    # 主机清单（系统管理）：原防火墙模块的主机资产表，现为全平台共用
    path('hosts/', views_hosts.hosts_list, name='api_hosts'),
    path('hosts/sync/', views_hosts.hosts_sync, name='api_hosts_sync'),
    path('hosts/<int:hid>/enabled/', views_hosts.host_enabled, name='api_host_enabled'),

    # 杀毒（阶段三）。防火墙接口已随模块下线于 2026-12 删除
    path('antivirus/audit/', views_secops.antivirus_audit, name='api_av_audit'),
    path('antivirus/tasks/', views_secops.antivirus_tasks, name='api_av_tasks'),
    path('antivirus/dashboard/', views_secops.antivirus_dashboard, name='api_av_dashboard'),
    path('antivirus/detections/', views_secops.antivirus_detections,
         name='api_av_detections'),
    path('antivirus/detections/<int:did>/', views_secops.antivirus_detection_detail,
         name='api_av_detection_detail'),
    path('antivirus/detections/<int:did>/preserve/', views_secops.antivirus_preserve,
         name='api_av_preserve'),
    path('antivirus/detections/<int:did>/review/', views_secops.antivirus_review,
         name='api_av_review'),
    path('antivirus/detections/<int:did>/restore/', views_secops.antivirus_restore,
         name='api_av_restore'),
    path('antivirus/detections/<int:did>/cleanup/', views_secops.antivirus_cleanup,
         name='api_av_cleanup'),
    path('antivirus/collect/', views_secops.antivirus_collect_all, name='api_av_collect'),

    # 报表 + 系统管理（阶段三）
    path('reports/', views_admin.reports_list, name='api_reports_list'),
    path('reports/generate/', views_admin.reports_generate, name='api_reports_generate'),
    path('reports/<int:pk>/status/', views_admin.reports_status, name='api_reports_status'),
    path('reports/<int:pk>/detail/', views_admin.reports_detail, name='api_reports_detail'),
    path('sysmanage/execlogs/', views_admin.execlogs_list, name='api_sys_execlogs'),
    path('sysmanage/execlogs/<int:pk>/', views_admin.execlog_detail, name='api_sys_execlog'),
    path('sysmanage/execlogs/purge/', views_admin.execlog_purge, name='api_sys_execlog_purge'),
    path('sysmanage/config/', views_admin.config_list, name='api_sys_config'),
    path('sysmanage/config/save/', views_admin.config_save, name='api_sys_config_save'),
    path('sysmanage/config/reset/', views_admin.config_reset, name='api_sys_config_reset'),
    path('sysmanage/config/audit/', views_admin.config_audit, name='api_sys_config_audit'),
]
