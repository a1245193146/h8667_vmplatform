"""内网 SSO 模块 hpjx.hpjx_sso 的替身——不是真货，只给离线验证用。

真包负责校验票据、注入 request.SsoUserInfo、把未登录的人重定向到登录页。
这里只保证 import 不报错：sso_require_login 是直接放行（既能直接修饰视图，
也能带参数使用，项目里两种写法都有），任何请求都不会被认证。
"""
from functools import wraps


class SSOMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)


def sso_require_login(view_func=None, **options):
    def decorator(func):
        @wraps(func)
        def wrapper(request, *args, **kwargs):
            return func(request, *args, **kwargs)
        return wrapper

    if view_func is None:
        return decorator
    return decorator(view_func)
