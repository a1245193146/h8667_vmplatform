"""主机清单同步：从 Ansible inventory 的 [windows] 组更新 FirewallHost。

这张表原属防火墙模块（所以名字里带 Firewall）。防火墙功能 2026-12 下线后，它成为
杀毒、运维分析、链路看板、服务器运维共用的主机资产表，本函数是它唯一的数据来源
（beat 每日 02:00，另可在「系统管理 → 主机清单」手动触发）。

只做 upsert：inventory 里消失的主机不在这里删除，也不自动停用——停用的机器由
管理员在主机清单里显式停用（enabled=False），避免 inventory 的一次误读把一批主机
从病毒采集与探活里摘掉。
"""
import logging

from django.conf import settings

from firewall.models import FirewallHost
from firewall.services.ansible_executor import parse_host_json, run_playbook

logger = logging.getLogger(__name__)


def sync_hosts_from_inventory(initiated_by='beat') -> int:
    """sync_inventory_hosts.yml → upsert FirewallHost；返回同步条数。

    initiated_by 进 Ansible 任务记录与执行留痕的"发起人"列：beat 定时触发写 beat，
    页面手动触发写用户名。

    inventory 文件优先用 settings.FW_INVENTORY_PATH；未配置时自动与执行器
    ANSIBLE_CONFIG['INVENTORY']（即 ansible-playbook -i 使用的文件）保持一致，
    避免 playbook 默认去读 /etc/ansible/hosts 导致 exit=2。
    """
    extra_vars = {}
    inv_path = getattr(settings, 'FW_INVENTORY_PATH', '')
    if not inv_path:
        cfg = getattr(settings, 'ANSIBLE_CONFIG', {}) or {}
        inv = cfg.get('INVENTORY', '') or ''
        if inv:
            workdir = (cfg.get('WORKDIR', '/etc/ansible') or '/etc/ansible').rstrip('/')
            inv_path = inv if inv.startswith('/') else f'{workdir}/{inv}'
    if inv_path:
        extra_vars['inventory_path'] = inv_path
    res = run_playbook('sync_inventory_hosts.yml', extra_vars, name='sync_inventory',
                       initiated_by=initiated_by or 'beat')
    if not res['ok']:
        logger.error('主机清单同步 playbook 执行失败: %s', res['error'])
        return 0
    # 该 playbook 在 Ansible 服务器本地执行，不连 Windows
    data = (parse_host_json(res['stdout'], 'localhost')
            or parse_host_json(res['stdout'], '127.0.0.1'))
    if data is None:
        logger.error('主机清单同步输出解析失败 task_ref=%s', res['task_ref'])
        return 0

    count = 0
    for item in data.get('hosts') or []:
        if not isinstance(item, dict):
            continue
        ip = str(item.get('ip') or '').strip()
        if not ip:
            continue
        FirewallHost.objects.update_or_create(
            ip=ip,
            defaults={
                'hostname': str(item.get('hostname') or ip)[:128],
                'ansible_group': str(item.get('group') or 'windows')[:128],
            },
        )
        count += 1
    logger.info('主机清单同步 %d 台主机', count)
    return count
