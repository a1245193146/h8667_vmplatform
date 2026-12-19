"""主机清单的 Celery 任务。

由 CELERY_BEAT_SCHEDULE 调度（见 h8667_vmplatform/settings.py）：
- firewall.tasks.inventory.sync_inventory_task  每日 02:00
页面「系统管理 → 主机清单」的同步按钮也异步触发同一个任务，并用 initiated_by
记下是谁点的——留痕与 Ansible 任务记录里都能看到这次同步的来源。
"""
import logging

from celery import shared_task

from firewall.services import host_inventory

logger = logging.getLogger(__name__)


@shared_task
def sync_inventory_task(initiated_by='beat'):
    """从 Ansible inventory 同步 [windows] 组主机到主机清单；返回同步条数。"""
    count = host_inventory.sync_hosts_from_inventory(initiated_by=initiated_by)
    logger.info('主机清单同步任务完成（由 %s 发起），同步 %d 台主机', initiated_by, count)
    return count
