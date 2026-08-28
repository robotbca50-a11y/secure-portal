"""Content-Security-Policy middleware with nonce support.

Inline <script> blocks get a per-request nonce via ``{{ csp_nonce }}`` in
templates. External scripts must be allow-listed here explicitly.
"""

import secrets

from django.conf import settings

CSP_DEFAULTS = {
    "default-src": ["'self'"],
    "script-src": ["'self'"],
    "style-src": ["'self'", "'unsafe-inline'"],
    "font-src": ["'self'", "data:"],
    "img-src": ["'self'", "data:", "blob:"],
    "connect-src": ["'self'"],
    "frame-ancestors": ["'self'"],
    "object-src": ["'none'"],
    "base-uri": ["'self'"],
    "form-action": ["'self'"],
    "frame-src": ["'self'"],
}


class CSPNonceMiddleware:
    """Attach a per-request script nonce and emit the CSP header.

    To allow an external host, add it to ``CSP_SCRIPT_SRC_EXTRA`` in settings.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.csp_nonce = secrets.token_urlsafe(16)
        response = self.get_response(request)

        extra_script = getattr(settings, "CSP_SCRIPT_SRC_EXTRA", [])
        nonce = f"'nonce-{request.csp_nonce}'"

        policy = dict(CSP_DEFAULTS)
        policy["script-src"] = list(policy["script-src"]) + [nonce] + list(extra_script)

        header = "; ".join(
            f"{directive} {' '.join(values)}" for directive, values in policy.items()
        )
        response["Content-Security-Policy"] = header
        return response