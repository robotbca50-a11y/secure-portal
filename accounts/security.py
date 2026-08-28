"""Security helpers: client IP, audit logging."""

import logging

from django.conf import settings

security_logger = logging.getLogger("security")

UA_TRUNCATE = 255


def get_client_ip(request):
    if getattr(settings, "RATE_LIMIT_TRUST_PROXY", False):
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "unknown")


def log_security_event(request, event_type, user=None, detail=""):
    """Persist a security event and mirror it to the security logger."""
    from .models import SecurityEvent

    ua = request.META.get("HTTP_USER_AGENT", "")[:UA_TRUNCATE]
    event = SecurityEvent.objects.create(
        user=user,
        event_type=event_type,
        ip=get_client_ip(request),
        user_agent=ua,
        detail=detail,
    )
    security_logger.info(
        "%s user=%s ip=%s detail=%r",
        event_type,
        getattr(user, "username", "-"),
        event.ip,
        detail,
    )
    return event