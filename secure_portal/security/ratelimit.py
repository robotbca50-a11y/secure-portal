"""Coarse per-IP request rate limiting.

Two layers:
  1. Global sliding window for every request (mitigates bursts / light DDoS).
  2. Stricter window for auth endpoints (login, register, OTP, reset).

Uses Django's cache backend. Presumes the deployment sets RATE_LIMIT_TRUST_CF
when sitting behind Cloudflare, or RATE_LIMIT_TRUST_PROXY behind a trusted
reverse proxy, so the real client IP is used instead of a spoofable header.
"""

import time

from django.conf import settings
from django.core.cache import cache
from django.http import HttpResponse


def _client_ip(request):
    if getattr(settings, "RATE_LIMIT_TRUST_CF", False):
        cf = request.META.get("HTTP_CF_CONNECTING_IP")
        if cf:
            return cf.split(",")[0].strip()

    if getattr(settings, "RATE_LIMIT_TRUST_PROXY", False):
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if forwarded:
            return forwarded.split(",")[0].strip()

    return request.META.get("REMOTE_ADDR", "unknown")


AUTH_PATH_KEYWORDS = ("login", "register", "send_otp", "verify_otp", "reset_password")


class RateLimitMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def _hit(self, scope, ip, path, limit, window, now):
        key = f"rl:{scope}:{ip}:{path}"
        current = [t for t in (cache.get(key) or []) if now - t < window]
        if len(current) >= limit:
            cache.set(key, current, window)
            return True
        current.append(now)
        cache.set(key, current, window)
        return False

    def _throttle(self, request, window):
        response = HttpResponse(
            "Terlalu banyak permintaan. Coba lagi beberapa saat.",
            status=429,
            content_type="text/plain; charset=utf-8",
        )
        response["Retry-After"] = str(int(window))
        return response

    def __call__(self, request):
        if not getattr(settings, "RATE_LIMIT_ENABLED", True):
            return self.get_response(request)

        ip = _client_ip(request)
        path = request.path
        method = request.method.upper()
        now = time.time()
        window = getattr(settings, "RATE_LIMIT_WINDOW_SECONDS", 300)

        global_limit = getattr(settings, "RATE_LIMIT_GLOBAL_PER_WINDOW", 300)
        if method != "OPTIONS" and self._hit("g", ip, "", global_limit, window, now):
            return self._throttle(request, window)

        is_auth = method in ("POST", "PUT", "PATCH") and any(
            k in path for k in AUTH_PATH_KEYWORDS
        )
        if is_auth:
            auth_limit = getattr(settings, "RATE_LIMIT_AUTH_PER_WINDOW", 10)
            if self._hit("a", ip, path, auth_limit, window, now):
                return self._throttle(request, window)

        return self.get_response(request)