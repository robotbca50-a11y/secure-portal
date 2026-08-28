"""Session-level security middleware."""

from django.utils.timezone import now

from .security import get_client_ip, log_security_event


class SessionSecurityMiddleware:
    """Detects abrupt client IP changes within an authenticated session.

    A sudden IP change (e.g. stolen session cookie used from elsewhere) is
    logged as a security event. Login itself binds the first-seen IP.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            current_ip = get_client_ip(request)
            session_ip = request.session.get("_session_ip")

            if session_ip is None:
                request.session["_session_ip"] = current_ip
            elif (
                session_ip != current_ip
                and not request.session.get("_ip_change_logged")
            ):
                log_security_event(
                    request,
                    "session_ip_change",
                    user=request.user,
                    detail=f"IP lama={session_ip} IP baru={current_ip}",
                )
                request.session["_ip_change_logged"] = True

        return self.get_response(request)