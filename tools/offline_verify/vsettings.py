"""离线验证用的 settings（仅供开发机自测，部署绝不使用）。

从生产 settings 出发，去掉全部网络依赖：SQLite 代替私有 MySQL 引擎，
Celery 的 broker / result backend 换成进程内实现。

验证库默认落在系统临时目录，不往仓库里写文件；要换位置设环境变量 VMP_VERIFY_DB。
"""
import os
import tempfile

from h8667_vmplatform.settings import *  # noqa: F401,F403

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': os.environ.get('VMP_VERIFY_DB')
                or os.path.join(tempfile.gettempdir(), 'h8667_verify.sqlite3'),
    },
}

CELERY_BROKER_URL = 'memory://'
CELERY_RESULT_BACKEND = 'cache+memory://'
