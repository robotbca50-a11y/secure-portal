"""Reject abusive requests before they consume view/DB resources.

App-level last line after WAF/reverse proxy: oversized bodies and absurd
URLs never reach the application logic.
"""

from django.conf import settings
from django.http import HttpResponse


class RequestGuardMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        self.max_body = getattr(settings, "REQUEST_MAX_BODY_BYTES", 1_048_576)
        self.max_url = getattr(settings, "REQUEST_MAX_URL_LENGTH", 2048)

    def __call__(self, request):
        if request.method in ("POST", "PUT", "PATCH"):
            length = request.META.get("CONTENT_LENGTH")
            if length and length.isdigit() and int(length) > self.max_body:
                return self._reject(413, "Payload terlalu besar.")

        if len(request.get_full_path()) > self.max_url:
            return self._reject(414, "URI terlalu panjang.")

        return self.get_response(request)

    def _reject(self, status, text):
        return HttpResponse(
            text, status=status, content_type="text/plain; charset=utf-8"
        )