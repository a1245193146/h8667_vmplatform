from unittest.mock import patch

from django.test import SimpleTestCase
from rest_framework.test import APIRequestFactory

from api.views_resize import vm_disks
from resize.models import AUTO_APPROVE_MAX_ADD_GB, DiskResizeTask
from resize.services import vc_service


class VmDisksApiTests(SimpleTestCase):
    def setUp(self):
        self.factory = APIRequestFactory()

    def _request(self, ip='10.2.20.154', authenticated=True):
        params = {} if ip is None else {'ip': ip}
        request = self.factory.get('/api/v1/resize/vm-disks/', params)
        if authenticated:
            request.SsoUserInfo = {
                'user_name': '测试用户',
                'roles_name': '职员',
            }
        return request

    @patch('api.views_resize.vc_service.get_vm_info')
    def test_requires_sso(self, get_vm_info):
        response = vm_disks(self._request(authenticated=False))

        self.assertEqual(response.status_code, 403)
        get_vm_info.assert_not_called()

    @patch('api.views_resize.vc_service.get_vm_info')
    def test_rejects_empty_ip(self, get_vm_info):
        response = vm_disks(self._request(ip=None))

        self.assertEqual(response.status_code, 400)
        self.assertFalse(response.data['ok'])
        get_vm_info.assert_not_called()

    @patch('api.views_resize.vc_service.get_vm_info')
    def test_returns_error_when_vcenter_query_fails(self, get_vm_info):
        get_vm_info.side_effect = RuntimeError('vCenter unavailable')

        response = vm_disks(self._request())

        self.assertEqual(response.status_code, 500)
        self.assertFalse(response.data['ok'])
        self.assertEqual(response.data['error'], 'vCenter unavailable')

    @patch('api.views_resize.vc_service.get_vm_info')
    def test_returns_disks_and_auto_approval_threshold(self, get_vm_info):
        vm_info = {
            'disks': [{
                'disk_key': 'scsi1000:0',
                'label': 'disk0',
                'size_gb': 100,
                'datastore': 'datastore1',
                'free_space_gb': 500,
            }],
            'has_snapshot': False,
            'power_state': 'poweredOn',
            'vm_name': 'vm-test',
        }
        get_vm_info.return_value = vm_info

        response = vm_disks(self._request())

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data['ok'])
        data = response.data['data']
        self.assertEqual(data['disks'], vm_info['disks'])
        self.assertEqual(data['vm_status']['vm_name'], 'vm-test')
        self.assertEqual(data['safe_reserved_gb'], vc_service.SAFE_RESERVED_GB)
        self.assertEqual(data['max_add_gb'], vc_service.MAX_ADD_GB)
        self.assertEqual(data['auto_approve_max_gb'], AUTO_APPROVE_MAX_ADD_GB)
        self.assertEqual(AUTO_APPROVE_MAX_ADD_GB, 200)
        get_vm_info.assert_called_once_with('10.2.20.154')


class DiskResizeTaskApprovalThresholdTests(SimpleTestCase):
    def test_auto_approval_threshold_boundary(self):
        self.assertFalse(DiskResizeTask(add_size=199).needs_approval)
        self.assertTrue(DiskResizeTask(add_size=200).needs_approval)
