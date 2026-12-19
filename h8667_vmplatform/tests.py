"""平台级回归测试：全部不连库、不连网络，任何环境都能跑。

    python manage.py test h8667_vmplatform

没有内网包 hpjx 的开发机改用离线验证启动器（做法见 MANUAL.md「离线验证」一节）：
    python tools/offline_verify/vrun.py test h8667_vmplatform api
"""
from django.conf import settings
from django.test import SimpleTestCase
from django.urls import Resolver404, resolve, reverse

RETIRED_TASK_MODULES = ('firewall.tasks.collection', 'firewall.tasks.lifecycle')


class BeatScheduleTests(SimpleTestCase):
    """Beat 里登记的每一条任务都必须真的能被 worker 找到。

    背景：删除一个模块时漏掉它的 beat 条目，worker 每隔十几分钟就会收到一条
    "Received unregistered task" 然后把消息丢弃——MANUAL 的 FAQ 记过这次事故。
    调度表在 settings 导入期就定死，只有测试能在部署前发现这种遗漏。
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from h8667_vmplatform.celery import app
        # worker 启动时就是这样装载各 app 的 tasks 模块的；装载后任务才登记进 app.tasks
        app.loader.import_default_modules()
        app.finalize()
        cls.app = app

    def test_every_scheduled_task_is_registered(self):
        missing = [entry['task'] for entry in settings.CELERY_BEAT_SCHEDULE.values()
                   if self.app.tasks.get(entry['task']) is None]
        self.assertEqual(
            missing, [],
            '这些任务写在 CELERY_BEAT_SCHEDULE 里却没有登记到 Celery：%s' % missing)

    def test_schedule_has_cron_and_no_retired_tasks(self):
        for name, entry in settings.CELERY_BEAT_SCHEDULE.items():
            with self.subTest(entry=name):
                self.assertIn('schedule', entry, 'beat 条目必须带 schedule')
                self.assertFalse(
                    entry['task'].startswith(RETIRED_TASK_MODULES),
                    '%s 属于已下线的防火墙采集，必须从调度表删除' % entry['task'])

    def test_host_inventory_sync_is_scheduled(self):
        """主机清单同步是主机资产表的唯一数据来源，绝不能从调度表里漏掉。"""
        tasks = [entry['task'] for entry in settings.CELERY_BEAT_SCHEDULE.values()]
        self.assertIn('firewall.tasks.inventory.sync_inventory_task', tasks)


class RetiredSettingsTests(SimpleTestCase):
    """已下线功能的配置项必须真的从 settings 里消失，而不是留着没人读。"""

    def test_firewall_and_trust_site_settings_are_gone(self):
        self.assertFalse(hasattr(settings, 'TRUST_SITE_CONFIG'))
        self.assertFalse(hasattr(settings, 'FW_INTERNAL_CIDRS'))

    def test_config_center_has_no_firewall_group(self):
        from sysmanage.services import config
        self.assertNotIn('FW_INTERNAL_CIDRS', config._SPEC_BY_KEY)
        self.assertEqual(config._SPEC_BY_KEY['FW_INVENTORY_PATH'][1], 'host')
        self.assertNotIn('fw', config.GROUP_LABELS)


class RetiredUrlTests(SimpleTestCase):
    """下线功能的地址必须 404：跳到别的页面会让人以为"功能还在，只是换了地方"。"""

    def test_retired_paths_do_not_resolve(self):
        for path in ('/firewall/', '/firewall/dashboard/', '/firewall/rules/',
                     '/trustsite/', '/trustsite/history/',
                     '/api/v1/firewall/dashboard/', '/api/v1/firewall/hosts/',
                     '/api/v1/resize/trustsite/', '/api/v1/resize/trustsite/list/'):
            with self.subTest(path=path), self.assertRaises(Resolver404):
                resolve(path)

    def test_host_endpoints_resolve(self):
        self.assertEqual(reverse('api_hosts'), '/api/v1/hosts/')
        self.assertEqual(reverse('api_hosts_sync'), '/api/v1/hosts/sync/')
        self.assertEqual(reverse('api_host_enabled', kwargs={'hid': 1}),
                         '/api/v1/hosts/1/enabled/')
        # 杀毒接口不受防火墙下线影响
        self.assertEqual(reverse('api_av_dashboard'), '/api/v1/antivirus/dashboard/')
