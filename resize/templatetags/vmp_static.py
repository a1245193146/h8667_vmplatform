"""给静态资源 URL 追加版本号（?v=<mtime>-<size>）。

为什么需要：内网用户反馈"改了样式但浏览器里没生效，文字还是顶到边框"。
CSS/JS 是长期缓存的静态文件，只要 URL 不变，浏览器就一直用本地旧副本 —— 平台
发的新版本样式因此看不出来。URL 带上内容版本后，文件一变链接就变，缓存自然失效。

为什么不用 ManifestStaticFilesStorage：生产环境直接在源码树上跑 runserver，
没有配置 STATIC_ROOT，也不允许执行 collectstatic（历史上报错过），
所以只能自己拼版本号。

找不到文件（路径写错、静态目录没挂上）时退回普通 URL，绝不因为版本计算失败
把页面样式整个弄没。
"""

import os

from django import template
from django.contrib.staticfiles import finders
from django.templatetags.static import static

register = template.Library()

# 进程内缓存：一次请求要给全站 CSS/JS 算版本，没必要每次 stat。
# 每次发版都会重启进程，缓存随之重建，新版本能立刻体现。
_version_cache = {}


def _version(path):
    if path in _version_cache:
        return _version_cache[path]
    ver = ''
    try:
        real = finders.find(path)
        if real:
            st = os.stat(real)
            ver = '%x-%x' % (int(st.st_mtime), st.st_size)
    except OSError:
        ver = ''
    _version_cache[path] = ver
    return ver


@register.simple_tag
def vmp_static(path):
    url = static(path)
    ver = _version(path)
    if not ver:
        return url
    return '%s%sv=%s' % (url, '&' if '?' in url else '?', ver)
