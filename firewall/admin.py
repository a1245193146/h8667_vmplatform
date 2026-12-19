from django.contrib import admin

from .models import AnsibleTaskRecord, FirewallHost

# 防火墙管理功能已下线（2026-12），其 6 个业务模型只作为表结构占位留在 models.py 里，
# 刻意不注册进后台——没有任何页面应该再去读写它们。


@admin.register(FirewallHost)
class FirewallHostAdmin(admin.ModelAdmin):
    """主机资产表。日常查看与启停走「系统管理 → 主机清单」，这里只做兜底。"""
    list_display = ('ip', 'hostname', 'ansible_group', 'os_version', 'department',
                    'is_online', 'enabled', 'updated_at')
    list_filter = ('enabled', 'is_online', 'ansible_group')
    search_fields = ('ip', 'hostname', 'os_version', 'department')
    readonly_fields = ('created_at', 'updated_at')
    ordering = ('ip',)


@admin.register(AnsibleTaskRecord)
class AnsibleTaskRecordAdmin(admin.ModelAdmin):
    list_display = ('name', 'task_ref', 'playbook', 'status', 'initiated_by',
                    'created_at', 'finished_at')
    list_filter = ('status', 'playbook')
    search_fields = ('task_ref', 'name', 'playbook', 'target_hosts')
    ordering = ('-id',)
