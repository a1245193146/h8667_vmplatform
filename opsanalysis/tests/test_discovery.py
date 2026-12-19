# -*- coding: utf-8 -*-
import os
import tempfile
from unittest import mock

from django.test import SimpleTestCase, TestCase

from opsanalysis.services import discovery
from opsanalysis.scripts import discover_jenkins, discover_nginx, discover_supervisor


def _example_inputs():
    nginx_data = {
        'global_error_log': '',
        'upstreams': [],
        'servers': [{
            'server_name': ['nqms.4307.com'],
            'listen': ['80'],
            'access_log': '/var/log/nginx/nqms.access.log',
            'error_log': '',
            'proxy_upstreams': ['10.2.20.179:8656'],
            'locations': [],
            'roots': [{'path': '/opt/release/ntx_project/frontend/dist',
                       'scope': 'server'}],
        }],
    }
    group_members = ['ntx_project', 'ntx-celery-worker', 'ntx-celery-beat']
    sup_by_ip = {
        '10.2.20.179': [
            {
                'name': 'ntx_project', 'port': 8656,
                'command': '/opt/venv/ntx/bin/python3 /opt/release/ntx/manage.py '
                           'runserver 0.0.0.0:8656 --noreload',
                'stdout_logfile': '/opt/logs/ntx.log',
                'groups': ['ntx'], 'group_members': group_members,
            },
            {
                'name': 'ntx-celery-worker', 'port': None,
                'command': 'celery worker', 'stdout_logfile': '',
                'groups': ['ntx'], 'group_members': group_members,
            },
            {
                'name': 'ntx-celery-beat', 'port': None,
                'command': 'celery beat', 'stdout_logfile': '',
                'groups': ['ntx'], 'group_members': group_members,
            },
        ],
    }
    jenkins_data = {
        'jobs': [
            {
                'job_name': 'ntx', 'deploy_ips': [], 'supervisor_programs': [],
                'ports': [], 'git_urls': ['https://git.example/team/ntx.git'],
                'git_names': ['ntx'], 'checkout_dirs': [],
            },
            {
                'job_name': 'ntx-frontend', 'deploy_ips': [],
                'supervisor_programs': [], 'ports': [],
                'git_urls': ['https://git.example/team/ntx-front.git'],
                'git_names': ['ntx-front'],
                'checkout_dirs': ['/opt/release/ntx_project/'],
            },
        ],
    }
    return nginx_data, jenkins_data, sup_by_ip


def _nginx_from_text(text):
    servers = []
    discover_nginx._walk_servers(discover_nginx._parse(text), servers)
    return {'servers': servers, 'upstreams': [], 'global_error_log': ''}


class CollectorParserTests(SimpleTestCase):
    def test_supervisor_group_members_are_attached_to_programs(self):
        text = (
            '[group:ntx]\n'
            'programs=ntx_project,ntx-celery-worker,ntx-celery-beat\n'
            '[program:ntx_project]\n'
            'command=/opt/venv/ntx/bin/python3 manage.py runserver 0.0.0.0:8656 --noreload\n'
            'stdout_logfile=/opt/logs/ntx.log\n'
            '[program:ntx-celery-worker]\n'
            'command=celery worker\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'ntx.ini')
            with open(path, 'w', encoding='utf-8') as f:
                f.write(text)
            progs, groups = [], {}
            discover_supervisor.parse_ini(path, 'ntx.ini', progs)
            discover_supervisor.parse_groups(path, groups)
            result = discover_supervisor.attach_groups(progs, groups)
        by_name = {p['name']: p for p in progs}
        self.assertEqual(by_name['ntx_project']['port'], 8656)
        self.assertEqual(by_name['ntx_project']['groups'], ['ntx'])
        self.assertEqual(by_name['ntx_project']['group_members'],
                         ['ntx_project', 'ntx-celery-worker'])
        self.assertEqual(result[0]['programs'],
                         ['ntx_project', 'ntx-celery-worker'])

    def test_nginx_collects_server_and_location_roots(self):
        tree = discover_nginx._parse(
            'server { server_name nqms.4307.com; listen 80; '
            'root /opt/release/ntx_project/frontend/dist; '
            'location /api { root /srv/api; } '
            'location / { try_files $uri /index.html; } }'
        )
        servers = []
        discover_nginx._walk_servers(tree, servers)
        roots = servers[0]['roots']
        self.assertIn({'path': '/opt/release/ntx_project/frontend/dist',
                       'scope': 'server'}, roots)
        self.assertIn({'path': '/srv/api', 'scope': 'location /api'}, roots)
        self.assertEqual(servers[0]['server_name'], ['nqms.4307.com'])

    def test_jenkins_reads_relative_target_directory_from_git_extension(self):
        xml = (
            '<project><scm class="hudson.plugins.git.GitSCM">'
            '<userRemoteConfigs><hudson.plugins.git.UserRemoteConfig>'
            '<url>https://git.example/team/ntx.git</url>'
            '</hudson.plugins.git.UserRemoteConfig></userRemoteConfigs>'
            '<extensions><hudson.plugins.git.extensions.impl.RelativeTargetDirectory>'
            '<relativeTargetDir>/opt/release/ntx_project/</relativeTargetDir>'
            '</hudson.plugins.git.extensions.impl.RelativeTargetDirectory>'
            '</extensions></scm>'
            '<other><relativeTargetDir>/not/a/checkout</relativeTargetDir></other>'
            '</project>'
        )
        info = discover_jenkins._extract(xml)
        self.assertEqual(info['checkout_dirs'], ['/opt/release/ntx_project/'])
        self.assertEqual(info['git_names'], ['ntx'])

        namespaced = xml.replace('<project>', '<project xmlns="urn:test">')
        self.assertEqual(
            discover_jenkins._extract(namespaced)['checkout_dirs'],
            ['/opt/release/ntx_project/'])

    def test_group_prefixed_supervisorctl_status_does_not_create_fake_programs(self):
        programs = [
            {'name': 'ntx_project', 'groups': ['ntx'], 'status': ''},
            {'name': 'ntx-celery-worker', 'groups': ['ntx'], 'status': ''},
        ]
        statuses = {
            'ntx:ntx_project': 'RUNNING',
            'ntx:ntx-celery-worker': 'RUNNING',
        }
        extra = discover_supervisor.apply_ctl_status(programs, statuses)
        self.assertFalse(extra)
        self.assertEqual([p['name'] for p in programs],
                         ['ntx_project', 'ntx-celery-worker'])
        self.assertEqual({p['status'] for p in programs}, {'RUNNING'})


class CorrelationTests(SimpleTestCase):
    def test_example_links_nginx_program_group_jenkins_and_frontend_by_path(self):
        nginx_data, jenkins_data, sup_by_ip = _example_inputs()
        apps = discovery.correlate(nginx_data, jenkins_data, sup_by_ip)
        main = next(a for a in apps if 'nqms.4307.com' in a.domains)
        self.assertEqual(main.server_ips, {'10.2.20.179'})
        self.assertEqual(main.ports, {8656})
        self.assertEqual(main.supervisor_program, 'ntx_project')
        self.assertEqual(main.supervisor_group, 'ntx')
        self.assertEqual(main.jenkins_jobs, ['ntx', 'ntx-frontend'])
        self.assertIn('/opt/release/ntx_project/frontend/dist', main.nginx_roots)
        self.assertEqual(main.git_project, 'https://git.example/team/ntx.git')

        facts = main.association_evidence
        group = next(e for e in facts if e['rule'] == 'group_to_jenkins')
        self.assertTrue(group['applied'])
        self.assertEqual(group['facts']['group'], 'ntx')
        self.assertEqual(group['facts']['anchors'][0]['group_members'], [
            'ntx_project', 'ntx-celery-worker', 'ntx-celery-beat'])
        self.assertIn('https://git.example/team/ntx.git', group['reason'])

        path = next(e for e in facts if e['rule'] == 'checkout_to_root')
        self.assertTrue(path['applied'])
        self.assertEqual(path['facts']['path_matches'], [{
            'checkout_dir': '/opt/release/ntx_project',
            'root': '/opt/release/ntx_project/frontend/dist',
        }])
        self.assertIn('https://git.example/team/ntx-front.git', path['reason'])

        # 同组非入口程序保持独立，不能只凭分组被并入 HTTP 服务。
        worker = next(a for a in apps if a.supervisor_program == 'ntx-celery-worker')
        self.assertNotIn('nqms.4307.com', worker.domains)
        self.assertEqual(worker.jenkins_jobs, [])

    def test_exact_reported_server_links_domain_to_media_proxy_program_and_jobs(self):
        nginx_data = _nginx_from_text('''
            server {
                server_name nqms.4307.com; listen 80;
                root /opt/release/ntx_project/frontend/dist/;
                index index.html;
                location / { try_files $uri $uri/ /index.html; }
                location /media/ { proxy_pass http://10.2.20.179:8656; }
            }
        ''')
        sup = {'10.2.20.179': [{
            'name': 'ntx_project', 'port': 8656,
            'command': 'runserver 0.0.0.0:8656',
            'groups': ['ntx'], 'group_members': ['ntx_project'],
        }]}
        jenkins = {'jobs': [
            {'job_name': 'ntx', 'deploy_ips': [], 'ports': [],
             'supervisor_programs': [], 'git_urls': ['https://git/ntx.git'],
             'git_names': ['ntx'], 'checkout_dirs': []},
            {'job_name': 'ntx_frontend', 'deploy_ips': [], 'ports': [],
             'supervisor_programs': [], 'git_urls': ['https://git/ntx-front.git'],
             'git_names': ['ntx-front'],
             'checkout_dirs': ['/opt/release/ntx_project/']},
        ]}
        apps = discovery.correlate(nginx_data, jenkins, sup)
        self.assertEqual(len(apps), 1)
        app = apps[0]
        self.assertEqual(app.domains, {'nqms.4307.com'})
        self.assertEqual(app.server_ips, {'10.2.20.179'})
        self.assertEqual(app.ports, {8656})
        self.assertEqual(app.supervisor_program, 'ntx_project')
        self.assertEqual(set(app.jenkins_jobs), {'ntx', 'ntx_frontend'})
        route_evidence = [e for e in app.association_evidence
                          if e['rule'] == 'nginx_route' and e['applied']]
        self.assertTrue(any(any(r.get('location') == '/media/' and
                                r.get('target') == '10.2.20.179:8656'
                                for r in e['facts'].get('routes', []))
                            for e in route_evidence))

    def test_multi_target_vhost_picks_ntx_by_workspace_anchor_and_keeps_other_related(self):
        nginx_data = _nginx_from_text('''
            server {
                server_name nqms.4307.com; listen 80;
                root /opt/release/ntx_project/frontend/dist/;
                location /media/ { proxy_pass http://10.2.20.179:8656; }
                location /other/ { proxy_pass http://10.2.20.179:9999; }
            }
        ''')
        sup = {'10.2.20.179': [
            {'name': 'ntx_project', 'port': 8656,
             'command': 'runserver 0.0.0.0:8656',
             'groups': ['ntx'], 'group_members': ['ntx_project']},
            {'name': 'other_project', 'port': 9999,
             'command': 'runserver 0.0.0.0:9999',
             'groups': ['other'], 'group_members': ['other_project']},
        ]}
        jenkins = {'jobs': [
            {'job_name': 'ntx', 'deploy_ips': [], 'ports': [],
             'supervisor_programs': [], 'git_urls': [], 'git_names': [],
             'checkout_dirs': []},
            {'job_name': 'ntx_frontend', 'deploy_ips': [], 'ports': [],
             'supervisor_programs': [], 'git_urls': [], 'git_names': [],
             'checkout_dirs': ['/opt/release/ntx_project/']},
            {'job_name': 'other', 'deploy_ips': [], 'ports': [],
             'supervisor_programs': [], 'git_urls': [], 'git_names': [],
             'checkout_dirs': []},
        ]}
        apps = discovery.correlate(nginx_data, jenkins, sup)
        main = next(a for a in apps if 'nqms.4307.com' in a.domains)
        self.assertEqual(main.supervisor_program, 'ntx_project')
        self.assertEqual(main.ports, {8656})
        self.assertEqual(set(main.jenkins_jobs), {'ntx', 'ntx_frontend'})
        self.assertNotIn('other', main.jenkins_jobs)
        self.assertNotIn('other_project', main.supervisor_program)
        self.assertTrue(any(e.get('relation') == 'related'
                            and any(r.get('location') == '/other/'
                                    for r in e['facts'].get('routes', []))
                            for e in main.association_evidence))
        self.assertTrue(any(a.supervisor_program == 'other_project' and
                            'nqms.4307.com' not in a.domains for a in apps))

    def test_separate_static_and_proxy_server_blocks_use_verified_workspace_anchor(self):
        nginx_data = _nginx_from_text('''
            server {
                server_name nqms.4307.com; listen 80;
                root /opt/release/ntx_project/frontend/dist/;
                location / { try_files $uri $uri/ /index.html; }
            }
            server {
                listen 8080;
                location /media/ { proxy_pass http://10.2.20.179:8656; }
            }
        ''')
        cluster = ['ntx_project', 'ntx-celery-worker']
        sup = {'10.2.20.179': [
            {'name': 'ntx_project', 'port': 8656,
             'command': 'runserver 0.0.0.0:8656',
             'groups': ['ntx'], 'group_members': cluster},
            {'name': 'ntx-celery-worker', 'port': None, 'command': 'celery worker',
             'groups': ['ntx'], 'group_members': cluster},
        ]}
        jenkins = {'jobs': [
            {'job_name': 'ntx', 'deploy_ips': [], 'ports': [],
             'supervisor_programs': [], 'git_urls': [], 'git_names': [],
             'checkout_dirs': []},
            {'job_name': 'ntx_frontend', 'deploy_ips': [], 'ports': [],
             'supervisor_programs': [], 'git_urls': [], 'git_names': [],
             'checkout_dirs': ['/opt/release/ntx_project/']},
        ]}
        apps = discovery.correlate(nginx_data, jenkins, sup)
        main = next(a for a in apps if 'nqms.4307.com' in a.domains)
        self.assertEqual(main.supervisor_program, 'ntx_project')
        self.assertEqual(main.server_ips, {'10.2.20.179'})
        self.assertEqual(main.ports, {8656})
        self.assertEqual(set(main.jenkins_jobs), {'ntx', 'ntx_frontend'})
        self.assertTrue(any(e['rule'] == 'workspace_anchor' and e['applied']
                            for e in main.association_evidence))

    def test_workspace_anchor_is_not_used_when_more_than_one_backend_matches(self):
        nginx_data = _nginx_from_text('''
            server {
                server_name nqms.4307.com; listen 80;
                root /opt/release/shared_app/frontend/dist/;
            }
        ''')
        sup = {
            '10.0.0.1': [{'name': 'shared_app', 'port': 8001,
                          'command': 'runserver 0.0.0.0:8001',
                          'groups': ['g1'], 'group_members': ['shared_app']}],
            '10.0.0.2': [{'name': 'shared_app', 'port': 8002,
                          'command': 'runserver 0.0.0.0:8002',
                          'groups': ['g2'], 'group_members': ['shared_app']}],
        }
        jenkins = {'jobs': [{
            'job_name': 'frontend-job', 'deploy_ips': [], 'ports': [],
            'supervisor_programs': [], 'git_urls': [], 'git_names': [],
            'checkout_dirs': ['/opt/release/shared_app/'],
        }]}
        apps = discovery.correlate(nginx_data, jenkins, sup)
        main = next(a for a in apps if 'nqms.4307.com' in a.domains)
        self.assertEqual(main.supervisor_program, '')
        self.assertFalse(any(e['rule'] == 'workspace_anchor' and e['applied']
                             for e in main.association_evidence))
        self.assertEqual(len([a for a in apps if a.supervisor_program == 'shared_app']), 2)

    def test_direct_proxy_target_is_included_in_supervisor_scan_hosts(self):
        nginx_data, jenkins_data, _ = _example_inputs()
        hosts = discovery._supervisor_scan_hosts(nginx_data, jenkins_data)
        self.assertEqual(hosts, ['10.2.20.179'])

    def test_jenkins_parameter_ips_do_not_expand_supervisor_scan_hosts(self):
        hosts = discovery._supervisor_scan_hosts(None, {'jobs': [{
            'job_name': 'minsso', 'deploy_ips': ['10.2.20.179', '10.2.20.250'],
        }]})
        self.assertEqual(hosts, [])

    def test_group_needs_exact_port_anchor_and_is_not_a_global_key(self):
        nginx_data, jenkins_data, _ = _example_inputs()
        sup = {'10.2.20.179': [{
            'name': 'ntx_project', 'port': 9999, 'command': 'runserver 0.0.0.0:8656',
            'groups': ['ntx'], 'group_members': ['ntx_project'],
        }]}
        apps = discovery.correlate(nginx_data, jenkins_data, sup)
        main = next(a for a in apps if 'nqms.4307.com' in a.domains)
        # 9999 不在反代目标中，不能精确锚定；名字兜底仍可用于展示，但不能桥接分组。
        self.assertNotIn('ntx', main.jenkins_jobs)
        self.assertTrue(all(not (e['rule'] == 'group_to_jenkins' and e['applied'])
                            for e in main.association_evidence))

    def test_group_prefers_same_name_job_over_a_frontend_sharing_the_repo_name(self):
        nginx_data, jenkins_data, sup = _example_inputs()
        # 前端 job 也引用 ntx 仓库时，分组应先认同名后端 job，前端再由 root 关联。
        jenkins_data['jobs'][1]['git_names'] = ['ntx']
        apps = discovery.correlate(nginx_data, jenkins_data, sup)
        main = next(a for a in apps if 'nqms.4307.com' in a.domains)
        self.assertEqual(main.jenkins_jobs, ['ntx', 'ntx-frontend'])

    def test_checkout_directory_uses_component_boundary(self):
        self.assertTrue(discovery._path_is_same_or_parent(
            '/opt/release/ntx_project', '/opt/release/ntx_project/frontend/dist'))
        self.assertFalse(discovery._path_is_same_or_parent(
            '/opt/release/ntx_project', '/opt/release/ntx_project_old/frontend/dist'))
        self.assertEqual(
            discovery._normalize_abs_path('/opt/release/ntx_project//frontend/../frontend/dist/'),
            '/opt/release/ntx_project/frontend/dist')
        self.assertEqual(discovery._normalize_abs_path('relative/dist'), '')
        self.assertEqual(discovery._normalize_abs_path('/opt/$app/dist'), '')
        self.assertEqual(
            discovery._checkout_dirs_for_job(
                {'checkout_dirs': ['/', '/opt', '/opt/release/ntx_project/']}),
            ['/opt/release/ntx_project'])

    def test_shared_repo_name_or_program_name_does_not_union_different_services(self):
        first, second = discovery._App('first'), discovery._App('second')
        for app, job, program in ((first, 'job-a', 'project_a'),
                                  (second, 'job-b', 'project_b')):
            app.jenkins_jobs = [job]
            app.jenkins_job = job
            app.supervisor_program = program
            app.git_name = 'shared-repo'
            app.git_project = 'https://git.example/team/shared-repo.git'
            app.names |= {job, program, 'shared-repo'}
            app.server_ips.add('10.2.20.179')
        merged = discovery._merge_apps({'first': first, 'second': second})
        self.assertEqual(len(merged), 2)

    def test_vhost_with_multiple_upstreams_does_not_copy_domain_to_each_backend(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [
                {'name': 'up_minsso', 'servers': [
                    {'ip': '10.0.0.10', 'port': 8001}]},
                {'name': 'up_hpjx', 'servers': [
                    {'ip': '10.0.0.11', 'port': 8002}]},
            ],
            'servers': [{
                'server_name': ['nqms.4307.com'], 'listen': ['80'],
                'proxy_upstreams': ['up_minsso', 'up_hpjx'],
                'access_log': '', 'error_log': '', 'roots': [],
            }],
        }
        apps = discovery.correlate(nginx_data, {'jobs': []}, {})
        with_domain = [a for a in apps if 'nqms.4307.com' in a.domains]
        self.assertEqual(len(with_domain), 1)
        self.assertFalse(with_domain[0].server_ips)
        backends = [a for a in apps if a.server_ips]
        self.assertEqual(len(backends), 2)
        self.assertTrue(all(not a.domains for a in backends))

    def test_two_domains_sharing_one_backend_are_not_merged(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [],
            'servers': [
                {'server_name': ['minsso.4307.com'],
                 'proxy_upstreams': ['10.0.0.20:9000'], 'listen': ['80'],
                 'access_log': '', 'error_log': '', 'roots': []},
                {'server_name': ['hpjx.4307.com'],
                 'proxy_upstreams': ['10.0.0.20:9000'], 'listen': ['80'],
                 'access_log': '', 'error_log': '', 'roots': []},
            ],
        }
        apps = discovery.correlate(nginx_data, {'jobs': []}, {})
        self.assertEqual(len([a for a in apps if 'minsso.4307.com' in a.domains]), 1)
        self.assertEqual(len([a for a in apps if 'hpjx.4307.com' in a.domains]), 1)
        self.assertTrue(all(a.domains != {'minsso.4307.com', 'hpjx.4307.com'}
                            for a in apps))

    def test_jenkins_program_name_cannot_cross_a_conflicting_deploy_ip(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [],
            'servers': [{
                'server_name': ['nqms.4307.com'],
                'proxy_upstreams': ['10.0.0.30:8656'], 'listen': ['80'],
                'access_log': '', 'error_log': '', 'roots': [],
            }],
        }
        sup = {'10.0.0.30': [{
            'name': 'ntx_project', 'port': 8656,
            'command': 'runserver 0.0.0.0:8656',
            'groups': ['ntx'], 'group_members': ['ntx_project'],
        }]}
        jenkins_data = {'jobs': [{
            'job_name': 'foreign_job', 'deploy_ips': ['10.99.99.99'],
            'ports': [], 'supervisor_programs': ['ntx_project'],
            'git_urls': [], 'git_names': [], 'checkout_dirs': [],
        }]}
        apps = discovery.correlate(nginx_data, jenkins_data, sup)
        main = next(a for a in apps if 'nqms.4307.com' in a.domains)
        self.assertNotIn('foreign_job', main.jenkins_jobs)
        self.assertTrue(any(a.jenkins_job == 'foreign_job' for a in apps))

    def test_two_domains_sharing_an_upstream_do_not_become_one_record(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [{
                'name': 'shared_backend', 'servers': [
                    {'ip': '10.0.0.40', 'port': 9000}],
            }],
            'servers': [
                {'server_name': ['minsso.4307.com'],
                 'proxy_upstreams': ['shared_backend'], 'listen': ['80'],
                 'access_log': '', 'error_log': '', 'roots': []},
                {'server_name': ['hpjx.4307.com'],
                 'proxy_upstreams': ['shared_backend'], 'listen': ['80'],
                 'access_log': '', 'error_log': '', 'roots': []},
            ],
        }
        apps = discovery.correlate(nginx_data, {'jobs': []}, {})
        self.assertTrue(all(a.domains != {'minsso.4307.com', 'hpjx.4307.com'}
                            for a in apps))
        for domain in ('minsso.4307.com', 'hpjx.4307.com'):
            self.assertTrue(any(domain in a.domains for a in apps))

    def test_multi_member_upstream_with_multiple_groups_does_not_pull_both_jobs(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [{
                'name': 'shared_pool', 'servers': [
                    {'ip': '10.0.0.51', 'port': 8001},
                    {'ip': '10.0.0.52', 'port': 8002},
                ],
            }],
            'servers': [{
                'server_name': ['same.example.test'],
                'proxy_upstreams': ['shared_pool'], 'listen': ['80'],
                'access_log': '', 'error_log': '', 'roots': [],
            }],
        }
        sup = {
            '10.0.0.51': [{
                'name': 'alpha_program', 'port': 8001,
                'command': 'runserver 0.0.0.0:8001',
                'groups': ['alpha'], 'group_members': ['alpha_program'],
            }],
            '10.0.0.52': [{
                'name': 'beta_program', 'port': 8002,
                'command': 'runserver 0.0.0.0:8002',
                'groups': ['beta'], 'group_members': ['beta_program'],
            }],
        }
        jenkins_data = {'jobs': [
            {'job_name': 'alpha', 'deploy_ips': [], 'ports': [],
             'supervisor_programs': [], 'git_urls': [], 'git_names': [],
             'checkout_dirs': []},
            {'job_name': 'beta', 'deploy_ips': [], 'ports': [],
             'supervisor_programs': [], 'git_urls': [], 'git_names': [],
             'checkout_dirs': []},
        ]}
        apps = discovery.correlate(nginx_data, jenkins_data, sup)
        self.assertFalse(any(a.jenkins_jobs == ['alpha', 'beta'] for a in apps))
        self.assertTrue(all(not ({'alpha', 'beta'} <= set(a.jenkins_jobs))
                            for a in apps))

    def test_independent_job_name_cannot_collide_with_upstream_identity(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [{
                'name': 'foreign_job',
                'servers': [{'ip': '10.0.0.41', 'port': 9000}],
            }],
            'servers': [{
                'server_name': ['collision.example.test'],
                'proxy_upstreams': ['foreign_job'], 'listen': ['80'],
                'access_log': '', 'error_log': '', 'roots': [],
            }],
        }
        jenkins_data = {'jobs': [{
            'job_name': 'foreign_job', 'deploy_ips': ['10.99.99.99'],
            'ports': [], 'supervisor_programs': ['p_other'],
            'git_urls': [], 'git_names': [], 'checkout_dirs': [],
        }]}
        apps = discovery.correlate(nginx_data, jenkins_data, {})
        upstream_app = next(a for a in apps if 'collision.example.test' in a.domains)
        self.assertNotIn('foreign_job', upstream_app.jenkins_jobs)
        self.assertTrue(any(a.jenkins_job == 'foreign_job' for a in apps))

    def test_group_edge_cannot_override_conflicting_domains(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [],
            'servers': [
                {'server_name': ['site-a.example.test'],
                 'proxy_upstreams': [], 'listen': ['80'],
                 'access_log': '', 'error_log': '',
                 'roots': [{'path': '/opt/release/a/frontend/dist',
                            'scope': 'server'}]},
                {'server_name': ['site-c.example.test'],
                 'proxy_upstreams': ['10.0.0.30:7000'], 'listen': ['80'],
                 'access_log': '', 'error_log': '', 'roots': []},
            ],
        }
        sup = {'10.0.0.30': [{
            'name': 'p_gamma', 'port': 7000,
            'command': 'runserver 0.0.0.0:7000',
            'groups': ['gamma'], 'group_members': ['p_gamma'],
        }]}
        jenkins_data = {'jobs': [{
            'job_name': 'frontend_for_a', 'deploy_ips': [],
            'ports': [], 'supervisor_programs': ['p_gamma'],
            'git_urls': [], 'git_names': [],
            'checkout_dirs': ['/opt/release/a/'],
        }]}
        apps = discovery.correlate(nginx_data, jenkins_data, sup)
        merged = next((a for a in apps if {'site-a.example.test',
                                           'site-c.example.test'} <= a.domains), None)
        self.assertIsNone(merged)
        site_a = next(a for a in apps if 'site-a.example.test' in a.domains)
        site_c = next(a for a in apps if 'site-c.example.test' in a.domains)
        self.assertNotIn('frontend_for_a', site_a.jenkins_jobs)
        self.assertIn('frontend_for_a', site_c.jenkins_jobs)

    def test_domainless_bridge_cannot_transitively_merge_two_domains(self):
        first, bridge, third = discovery._App('first'), discovery._App('bridge'), discovery._App('third')
        first.domains.add('first.example.test')
        third.domains.add('third.example.test')
        first.add_ipport('10.0.0.1', 8001)
        bridge.add_ipport('10.0.0.1', 8001)
        bridge.add_ipport('10.0.0.2', 8002)
        third.add_ipport('10.0.0.2', 8002)
        merged = discovery._merge_apps({'first': first, 'bridge': bridge, 'third': third})
        self.assertGreaterEqual(len(merged), 2)
        self.assertFalse(any({'first.example.test', 'third.example.test'} <= a.domains
                             for a in merged))

    def test_single_program_name_fallback_does_not_become_authoritative_supervisor(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [],
            'servers': [{
                'server_name': ['other.example.test'],
                'proxy_upstreams': ['10.0.0.30:9999'], 'listen': ['80'],
                'access_log': '', 'error_log': '', 'roots': [],
            }],
        }
        sup = {'10.0.0.30': [{
            'name': 'ntx_project', 'port': 8656,
            'command': 'runserver 0.0.0.0:8656', 'groups': ['ntx'],
            'group_members': ['ntx_project'],
        }]}
        apps = discovery.correlate(nginx_data, {'jobs': []}, sup)
        main = next(a for a in apps if 'other.example.test' in a.domains)
        self.assertEqual(main.supervisor_program, '')
        self.assertFalse(main.proxy_anchors)
        self.assertTrue(any(e['rule'] == 'proxy_to_program' and not e['applied']
                            for e in main.association_evidence))

    def test_ambiguous_checkout_jobs_are_not_merged(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [],
            'servers': [{
                'server_name': ['static.example.test'], 'listen': ['80'],
                'proxy_upstreams': [], 'access_log': '', 'error_log': '',
                'roots': [{'path': '/opt/release/demo/frontend/dist',
                           'scope': 'server'}],
            }],
        }
        jenkins_data = {'jobs': [
            {'job_name': 'demo-a', 'git_urls': [], 'git_names': [],
             'deploy_ips': [], 'ports': [], 'supervisor_programs': [],
             'checkout_dirs': ['/opt/release/demo/']},
            {'job_name': 'demo-b', 'git_urls': [], 'git_names': [],
             'deploy_ips': [], 'ports': [], 'supervisor_programs': [],
             'checkout_dirs': ['/opt/release/demo/']},
        ]}
        apps = discovery.correlate(nginx_data, jenkins_data, {})
        main = next(a for a in apps if 'static.example.test' in a.domains)
        self.assertNotIn('demo-a', main.jenkins_jobs)
        self.assertNotIn('demo-b', main.jenkins_jobs)
        self.assertTrue(any(not e['applied'] and e['rule'] == 'checkout_to_root'
                            for e in main.association_evidence))

    def test_multiple_anchored_services_in_same_group_are_ambiguous(self):
        nginx_data = {
            'global_error_log': '', 'upstreams': [],
            'servers': [
                {'server_name': ['a.example.test'], 'proxy_upstreams': ['10.0.0.1:8001'],
                 'listen': ['80'], 'access_log': '', 'error_log': '', 'roots': []},
                {'server_name': ['b.example.test'], 'proxy_upstreams': ['10.0.0.1:8002'],
                 'listen': ['80'], 'access_log': '', 'error_log': '', 'roots': []},
            ],
        }
        group = ['p1', 'p2']
        sup = {'10.0.0.1': [
            {'name': 'p1', 'port': 8001, 'command': 'runserver 0.0.0.0:8001',
             'groups': ['samegroup'], 'group_members': group},
            {'name': 'p2', 'port': 8002, 'command': 'runserver 0.0.0.0:8002',
             'groups': ['samegroup'], 'group_members': group},
        ]}
        jenkins_data = {'jobs': [
            {'job_name': 'samegroup', 'git_urls': [], 'git_names': [],
             'deploy_ips': [], 'ports': [], 'supervisor_programs': [],
             'checkout_dirs': []},
        ]}
        apps = discovery.correlate(nginx_data, jenkins_data, sup)
        main = [a for a in apps if a.domains & {'a.example.test', 'b.example.test'}]
        self.assertEqual(len(main), 2)
        for app in main:
            self.assertNotIn('samegroup', app.jenkins_jobs)
            self.assertTrue(any(not e['applied'] and e['rule'] == 'group_to_jenkins'
                                for e in app.association_evidence))

    def test_three_projects_on_one_host_stay_separate_even_with_noisy_jenkins_ips(self):
        projects = {
            'minsso': (8123, 'minsso.4307.com'),
            'hpjx': (8000, 'hpjx.4307.com'),
            'ntx': (8656, 'nqms.4307.com'),
        }
        servers = []
        supervisors = []
        jobs = []
        for name, (port, domain) in projects.items():
            servers.append({
                'server_name': [domain], 'listen': ['80'],
                'proxy_upstreams': ['10.2.20.179:%d' % port],
                'access_log': '/var/log/nginx/%s.access.log' % name,
                'error_log': '', 'roots': [{
                    'path': '/opt/release/%s/frontend/dist' % name,
                    'scope': 'server',
                }],
            })
            supervisors.append({
                'name': '%s_project' % name, 'port': port,
                'command': 'runserver 0.0.0.0:%d' % port,
                'groups': [name],
                'group_members': ['%s_project' % name, '%s_worker' % name],
            })
            supervisors.append({
                'name': '%s_worker' % name, 'port': None,
                'command': 'celery worker', 'groups': [name],
                'group_members': ['%s_project' % name, '%s_worker' % name],
            })
            # 模拟真实 Jenkins：所有部署参数里都混入多个 IP、多个端口。它们
            # 只能是弱线索，不能让三条记录互相借用归属。
            jobs.append({
                'job_name': name, 'deploy_ips': ['10.2.20.179', '10.2.20.250'],
                'ports': [8123, 8000, 8656],
                'supervisor_programs': [], 'git_urls': [],
                'git_names': [], 'checkout_dirs': [],
            })
            jobs.append({
                'job_name': '%s_frontend' % name,
                'deploy_ips': ['10.2.20.250'], 'ports': [80],
                'supervisor_programs': [], 'git_urls': [],
                'git_names': [],
                'checkout_dirs': ['/opt/release/%s/' % name],
            })
        nginx_data = {'global_error_log': '', 'upstreams': [], 'servers': servers}
        sup_by_ip = {'10.2.20.179': supervisors}
        apps = discovery.correlate(nginx_data, {'jobs': jobs}, sup_by_ip)
        for name, (port, domain) in projects.items():
            main = next(a for a in apps if domain in a.domains)
            self.assertEqual(main.domains, {domain})
            self.assertEqual(main.server_ips, {'10.2.20.179'})
            self.assertEqual(main.ports, {port})
            self.assertEqual(main.supervisor_program, '%s_project' % name)
            self.assertEqual(main.supervisor_group, name)
            self.assertEqual(main.jenkins_jobs, [name, '%s_frontend' % name])
            self.assertEqual(main.nginx_roots,
                             {'/opt/release/%s/frontend/dist' % name})
        for app in apps:
            self.assertNotIn('10.2.20.250', app.server_ips)


class UpsertTests(TestCase):
    def _app(self, name='nqms.4307.com'):
        app = discovery._App(name)
        app.domains.add(name)
        app.nginx_roots.add('/opt/release/ntx_project/frontend/dist')
        app.supervisor_program = 'ntx_project'
        app.supervisor_group = 'ntx'
        app.add_jenkins_job('ntx')
        app.association_evidence.append({
            'rule': 'group_to_jenkins', 'title': '分组', 'applied': True,
            'facts': {'group': 'ntx'}, 'reason': 'group ntx -> job ntx',
        })
        app.evidence.append('group ntx -> job ntx')
        return app

    @mock.patch('opsanalysis.services.discovery.detect_os_type', return_value='unknown')
    def test_auto_candidate_is_refreshed_and_rerun_is_idempotent(self, _detect):
        from opsanalysis.models import ServiceRegistry

        app = self._app()
        stats = discovery.upsert_apps([app])
        self.assertEqual(stats['created'], 1)
        row = ServiceRegistry.objects.get(canonical_name='ntx_project')
        self.assertEqual(row.supervisor_group, 'ntx')
        self.assertEqual(row.nginx_roots, ['/opt/release/ntx_project/frontend/dist'])
        self.assertTrue(row.association_evidence)

        stats = discovery.upsert_apps([app])
        self.assertEqual(stats['skipped'], 1)

        app.nginx_roots = {'/opt/release/ntx_project/next/dist'}
        app.supervisor_group = 'next'
        app.association_evidence = [{
            'rule': 'group_to_jenkins', 'title': '分组', 'applied': True,
            'facts': {'group': 'next'}, 'reason': 'group next',
        }]
        app.jenkins_jobs = ['next']
        app.jenkins_job = 'next'
        stats = discovery.upsert_apps([app])
        self.assertEqual(stats['updated'], 1)
        row.refresh_from_db()
        self.assertEqual(row.nginx_roots, ['/opt/release/ntx_project/next/dist'])
        self.assertEqual(row.supervisor_group, 'next')
        self.assertEqual(row.jenkins_jobs, ['next'])
        self.assertEqual(row.association_evidence[0]['reason'], 'group next')

    @mock.patch('opsanalysis.services.discovery.detect_os_type', return_value='unknown')
    def test_auto_candidate_clears_previous_polluted_memberships(self, _detect):
        from opsanalysis.models import ServiceRegistry

        app = self._app()
        discovery.upsert_apps([app])
        row = ServiceRegistry.objects.get(canonical_name='ntx_project')
        row.domains = ['minsso.4307.com', 'hpjx.4307.com', 'nqms.4307.com']
        row.aliases = ['hpjx', 'minsso']
        row.server_ips = ['10.2.20.179', '10.2.20.250']
        row.jenkins_jobs = ['minsso', 'hpjx', 'ntx', 'ntx_frontend']
        row.save()

        discovery.upsert_apps([app])
        row.refresh_from_db()
        self.assertEqual(row.domains, ['nqms.4307.com'])
        self.assertEqual(row.server_ips, [])
        self.assertEqual(row.jenkins_jobs, ['ntx'])
        self.assertEqual(row.aliases, [])

    @mock.patch('opsanalysis.services.discovery.detect_os_type', return_value='unknown')
    def test_example_correlation_is_persisted_as_one_complete_candidate(self, _detect):
        from opsanalysis.models import ServiceRegistry

        apps = discovery.correlate(*_example_inputs())
        discovery.upsert_apps(apps)
        row = ServiceRegistry.objects.get(canonical_name='ntx_project')
        self.assertEqual(row.domains, ['nqms.4307.com'])
        self.assertEqual(row.supervisor_group, 'ntx')
        self.assertEqual(row.jenkins_jobs, ['ntx', 'ntx-frontend'])
        self.assertEqual(row.nginx_roots,
                         ['/opt/release/ntx_project/frontend/dist'])
        self.assertEqual(row.port, 8656)
        self.assertTrue(any(e['rule'] == 'group_to_jenkins'
                            for e in row.association_evidence))
        self.assertTrue(any(e['rule'] == 'checkout_to_root'
                            for e in row.association_evidence))
        self.assertIn('https://git.example/team/ntx-front.git', row.confidence)

    @mock.patch('opsanalysis.services.discovery.detect_os_type', return_value='unknown')
    def test_manual_confirmed_record_only_gets_empty_fields_and_new_evidence(self, _detect):
        from opsanalysis.models import ServiceRegistry

        row = ServiceRegistry.objects.create(
            canonical_name='auto-program', status='confirmed', source='manual',
            port=8000, domains=['nqms.4307.com'], supervisor_program='manual-program',
            jenkins_jobs=['manual-job'], nginx_roots=['/manual/root'],
            association_evidence=[{'rule': 'manual', 'applied': True,
                                   'reason': 'keep me'}],
        )
        app = self._app()
        # 端口与手工记录不冲突，发现才会命中同一登记；重叠字段仍不能被自动值覆盖。
        app.port = 8000
        app.supervisor_program = 'auto-program'
        app.add_jenkins_job('auto-job')
        app.supervisor_group = 'ntx'
        discovery.upsert_apps([app])
        row.refresh_from_db()
        self.assertEqual(row.port, 8000)
        self.assertEqual(row.supervisor_program, 'manual-program')
        self.assertEqual(row.jenkins_jobs, ['manual-job'])
        self.assertEqual(row.status, 'confirmed')
        self.assertEqual(row.source, 'manual')
        self.assertEqual(row.supervisor_group, 'ntx')
        self.assertIn('/manual/root', row.nginx_roots)
        self.assertIn('/opt/release/ntx_project/frontend/dist', row.nginx_roots)
        self.assertEqual(row.association_evidence[0]['reason'], 'keep me')
        self.assertTrue(any(e.get('rule') == 'group_to_jenkins'
                            for e in row.association_evidence))

    @mock.patch('opsanalysis.services.discovery.detect_os_type', return_value='unknown')
    def test_excluded_tombstone_is_not_rewritten(self, _detect):
        from opsanalysis.models import ServiceRegistry

        row = ServiceRegistry.objects.create(
            canonical_name='ntx_project', status='excluded', source='manual',
            supervisor_group='old', nginx_roots=[], association_evidence=[],
        )
        stats = discovery.upsert_apps([self._app()])
        row.refresh_from_db()
        self.assertEqual(stats['excluded_hits'], 1)
        self.assertEqual(row.supervisor_group, 'old')
        self.assertEqual(row.association_evidence, [])

    @mock.patch('opsanalysis.services.discovery.detect_os_type', return_value='unknown')
    def test_absorbed_auto_candidate_is_retired(self, _detect):
        from opsanalysis.models import ServiceRegistry

        ServiceRegistry.objects.create(
            canonical_name='old-nginx-candidate', status='candidate', source='auto')
        app = self._app()
        app.absorbed.add('old-nginx-candidate')
        stats = discovery.upsert_apps([app])
        self.assertEqual(stats['retired'], 1)
        self.assertFalse(ServiceRegistry.objects.filter(
            canonical_name='old-nginx-candidate').exists())
