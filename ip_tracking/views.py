from django_ratelimit.decorators import ratelimit
from django.views import View
from django.contrib.auth.views import LoginView
from django.http import JsonResponse


class LoginView(LoginView):
    get_rate = lambda g, r: "5/m" if r.user.is_authenticated else "10/m"

    @ratelimit(key="ip", rate=get_rate)
    def post(self, request, *args, **kwargs):
        was_limited = getattr(request, "limited", False)
        if was_limited:
            return JsonResponse(
                {"error": "Too many login attempts. Please try again later."},
                status=429,
            )
        return super().post(request, *args, **kwargs)
