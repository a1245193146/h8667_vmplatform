"""离线验证启动器：在没有内网私有包的机器上让项目可以导入、跑测试。

    python tools/offline_verify/vrun.py check
    python tools/offline_verify/vrun.py makemigrations --check --dry-run --noinput
    python tools/offline_verify/vrun.py migrate --noinput
    python tools/offline_verify/vrun.py test h8667_vmplatform api

它做了四件事，全部只在本进程内生效：
  - DJANGO_SETTINGS_MODULE=vsettings：生产 settings，但数据库换成 SQLite、
    Celery 换成进程内的 broker / backend；
  - 把本目录放进 sys.path：其中的 hpjx/ 是**替身包**，SSO 直接放行，不认证任何人；
  - pyVmomi / pyVim / pypsrp 只在导入期给空壳，永远不该被真正调用；
  - 把仓库根目录放进 sys.path。

红线：这个目录只给开发机自测用。它不连任何内网主机，也绝不能被部署使用——
runserver、celery、gunicorn、wsgi 这些正式入口都不会加载这里的替身，
DJANGO_SETTINGS_MODULE 也不能在生产环境指向 vsettings。
做法说明见 MANUAL.md「离线验证」一节。
"""
import importlib.abc
import importlib.machinery
import os
import sys
import types

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO_ROOT)
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
os.environ['DJANGO_SETTINGS_MODULE'] = 'vsettings'

DUMMY_ROOTS = ('pyVmomi', 'pyVim', 'pypsrp')


class _DummyMeta(type):
    def __getattr__(cls, name):
        return _Dummy


class _Dummy(metaclass=_DummyMeta):
    def __init__(self, *args, **kwargs):
        pass

    def __getattr__(self, name):
        return _Dummy()

    def __call__(self, *args, **kwargs):
        return _Dummy()


class _DummyLoader(importlib.abc.Loader):
    def create_module(self, spec):
        module = types.ModuleType(spec.name)
        module.__path__ = []          # behaves as a package
        module.__getattr__ = lambda name: _Dummy
        return module

    def exec_module(self, module):
        pass


class _DummyFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.', 1)[0] in DUMMY_ROOTS:
            return importlib.machinery.ModuleSpec(fullname, _DummyLoader(), is_package=True)
        return None


sys.meta_path.append(_DummyFinder())

from django.core.management import execute_from_command_line  # noqa: E402

execute_from_command_line([sys.argv[0]] + sys.argv[1:])
