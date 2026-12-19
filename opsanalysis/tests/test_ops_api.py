import json

from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIRequestFactory

from api import views_ops
from opsanalysis.models import ServiceRegistry


class OpsServiceListApiTests(TestCase):
    def setUp(self):
        self.factory = APIRequestFactory()
        self.user = {'user_name': '测试用户', 'roles_name': ''}

    def _request(self, method='get', path='/api/v1/opsanalysis/services/', data=None,
                 user=None):
        request = getattr(self.factory, method)(path, data or {}, format='json')
        request.SsoUserInfo = user or self.user
        return request

    def test_list_returns_source_and_evidence_for_drawer(self):
        now = timezone.now()
        ServiceRegistry.objects.create(
            canonical_name='ntx_project',
            domains=['nqms.4307.com'],
            server_ips=['10.2.20.179'],
            supervisor_program='ntx_project',
            supervisor_group='ntx',
            nginx_roots=['/opt/release/ntx_project/frontend/dist'],
            jenkins_jobs=['ntx', 'ntx_frontend'],
            git_project='https://git.example/team/ntx.git',
            source='manual',
            confidence='人工确认的来源',
            association_evidence=[{
                'rule': 'group_to_jenkins', 'title': '分组匹配',
                'applied': True, 'reason': 'group ntx -> jenkins ntx',
            }],
            last_online_at=now,
        )
        response = views_ops.services_list(self._request())
        self.assertEqual(response.status_code, 200)
        item = response.data['data']['items'][0]
        self.assertEqual(item['source'], 'manual')
        self.assertEqual(item['source_display'], '人工登记')
        self.assertEqual(item['supervisor_group'], 'ntx')
        self.assertEqual(item['nginx_roots'],
                         ['/opt/release/ntx_project/frontend/dist'])
        self.assertEqual(item['association_evidence'][0]['rule'], 'group_to_jenkins')
        self.assertEqual(item['confidence'], '人工确认的来源')
        self.assertTrue(item['online_recent'])
        self.assertEqual(item['online_ago_text'], '刚刚')
        self.assertEqual(item['os_type_display'], '未知')
        self.assertEqual(item['source_urls']['Nginx'], 'http://nqms.4307.com')
        self.assertIn('/job/ntx/', item['source_urls']['Jenkins'])
        self.assertEqual(item['source_urls']['Git'],
                         'https://git.example/team/ntx.git')
        self.assertTrue(item['source_urls']['Supervisor'].startswith(
            'http://10.2.20.179:9999/logtail/ntx_project'))

    def test_list_serves_requested_page_and_total_for_pager(self):
        ServiceRegistry.objects.bulk_create([
            ServiceRegistry(canonical_name='svc-%02d' % i) for i in range(35)
        ])
        response = views_ops.services_list(self._request(
            path='/api/v1/opsanalysis/services/?page=2&page_size=10'))
        self.assertEqual(response.status_code, 200)
        data = response.data['data']
        self.assertEqual(data['total'], 35)
        self.assertEqual(data['page'], 2)
        self.assertEqual(data['page_size'], 10)
        self.assertEqual(len(data['items']), 10)

    def test_exclude_visible_in_excluded_filter_and_restorable(self):
        row = ServiceRegistry.objects.create(
            canonical_name='noise', status='candidate', source='auto')
        admin = {'user_name': '管理员', 'roles_name': '兼职信息化管理员'}
        response = views_ops.service_exclude(
            self._request('post', user=admin), row.pk)
        self.assertEqual(response.status_code, 200)
        row.refresh_from_db()
        self.assertEqual(row.status, 'excluded')

        # 默认列表不显示墓碑，但“已排除”筛选能找到，才能从界面恢复。
        hidden = views_ops.services_list(self._request())
        self.assertEqual(len(hidden.data['data']['items']), 0)
        visible = views_ops.services_list(self._request(
            path='/api/v1/opsanalysis/services/?status=excluded'))
        visible_item = visible.data['data']['items'][0]
        self.assertEqual(visible_item['canonical_name'], 'noise')
        self.assertEqual(visible_item['status_display'], '已排除')

        response = views_ops.service_restore(
            self._request('post', user=admin), row.pk)
        self.assertEqual(response.status_code, 200)
        row.refresh_from_db()
        self.assertEqual(row.status, 'candidate')

    def test_non_admin_exclude_returns_actionable_error(self):
        row = ServiceRegistry.objects.create(canonical_name='noise')
        response = views_ops.service_exclude(self._request('post'), row.pk)
        self.assertEqual(response.status_code, 403)
        self.assertIn('管理员', json.loads(response.content)['error'])

    def test_manual_create_preserves_multi_jobs_and_manual_source(self):
        payload = {
            'canonical_name': 'manual_ntx', 'domains': 'nqms.4307.com\n',
            'server_ips': ['10.2.20.179'], 'port': '8656', 'os_type': 'linux',
            'supervisor_program': 'ntx_project', 'supervisor_group': 'ntx',
            'jenkins_jobs': ['ntx', 'ntx_frontend'], 'git_project': 'https://git/ntx.git',
            'nginx_roots': '/opt/release/ntx_project/frontend/dist',
            'status': 'confirmed',
        }
        response = views_ops.service_create(self._request('post', data=payload))
        self.assertEqual(response.status_code, 200)
        row = ServiceRegistry.objects.get(pk=response.data['data']['id'])
        self.assertEqual(row.source, 'manual')
        self.assertEqual(row.status, 'confirmed')
        self.assertEqual(row.domains, ['nqms.4307.com'])
        self.assertEqual(row.jenkins_jobs, ['ntx', 'ntx_frontend'])
        self.assertEqual(row.jenkins_job, 'ntx')
        self.assertEqual(row.supervisor_group, 'ntx')

    def test_manual_update_changes_fields_and_freezes_automatic_refresh(self):
        row = ServiceRegistry.objects.create(
            canonical_name='auto_ntx', source='auto', status='candidate',
            domains=['wrong.example.test'], jenkins_jobs=['wrong_job'])
        payload = {
            'canonical_name': 'ntx_project', 'domains': ['nqms.4307.com'],
            'server_ips': ['10.2.20.179'], 'port': 8656,
            'supervisor_program': 'ntx_project', 'supervisor_group': 'ntx',
            'jenkins_jobs': ['ntx'], 'nginx_roots': ['/opt/release/ntx_project'],
            'status': 'confirmed',
        }
        response = views_ops.service_update(
            self._request('post', data=payload), row.pk)
        self.assertEqual(response.status_code, 200)
        row.refresh_from_db()
        self.assertEqual(row.canonical_name, 'ntx_project')
        self.assertEqual(row.source, 'manual')
        self.assertEqual(row.domains, ['nqms.4307.com'])
        self.assertEqual(row.jenkins_jobs, ['ntx'])
        self.assertEqual(row.supervisor_group, 'ntx')

    def test_manual_create_rejects_duplicate_or_bad_port(self):
        ServiceRegistry.objects.create(canonical_name='taken')
        duplicate = views_ops.service_create(self._request('post', data={
            'canonical_name': 'taken'}))
        self.assertEqual(duplicate.status_code, 400)
        bad_port = views_ops.service_create(self._request('post', data={
            'canonical_name': 'new-one', 'port': '70000'}))
        self.assertEqual(bad_port.status_code, 400)
