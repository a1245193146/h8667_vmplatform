from django.apps import AppConfig


class FirewallConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    # 应用名 firewall 沿用：应用标签决定表名、迁移记录与其它应用的外键依赖
    # （antivirus / opsanalysis 的初始迁移都依赖 firewall.0001），改名要动迁移历史。
    name = 'firewall'
    verbose_name = '主机资产与 Ansible 执行'
