"""Additional hardening response headers beyond Django's defaults."""

from django.conf import settings


class SecurityHeadersMiddleware:
    """Set a consistent set of security response headers on every response."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)

        response.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.setdefault("X-Content-Type-Options", "nosniff")
        response.setdefault(
            "Referrer-Policy",
            "strict-origin-when-cross-origin",
        )
        response.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
        )
        response.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.setdefault("X-Permitted-Cross-Domain-Policies", "none")

        if settings.DEBUG and request.path.startswith(settings.STATIC_URL):
            response["Cache-Control"] = "no-store"

        return response