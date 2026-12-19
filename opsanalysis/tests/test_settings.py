"""服务登记离线测试的轻量设置：不连接生产 MySQL，只装必要 app。"""

from h8667_vmplatform.settings import *  # noqa: F401,F403


DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': ':memory:',
    }
}

# 发现与登记只依赖这些模型；不需要启动其它业务 app，更不触碰生产库。
INSTALLED_APPS = [
    'django.contrib.contenttypes',
    'django.contrib.auth',
    'firewall',
    'opsanalysis',
]

ROOT_URLCONF = 'opsanalysis.tests.test_urls'
