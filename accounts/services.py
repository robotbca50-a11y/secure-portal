"""OTP generation, hashing, verification, and delivery."""

import hmac
import hashlib
import secrets

from django.conf import settings
from django.core.mail import send_mail
from django.utils import timezone

from .models import OTPCode, AppUser


def generate_otp(digits=6):
    """Cryptographically random numeric OTP."""
    return f"{secrets.randbelow(10 ** digits):0{digits}d}"


def _digest(code):
    return hashlib.sha256(code.encode()).hexdigest()


def create_otp_for(user, purpose="password_reset"):
    code = generate_otp()
    otp = OTPCode.objects.create(
        user=user,
        purpose=purpose,
        digest=_digest(code),
        expires_at=timezone.now()
        + timezone.timedelta(seconds=settings.OTP_LIFETIME_SECONDS),
    )
    return otp, code


def verify_otp(user, purpose, code):
    """Verify a code in constant time. Returns (ok: bool, otp: OTPCode|None)."""
    if not code or not code.isdigit():
        return False, None
    candidates = user.otp_codes.filter(purpose=purpose, used=False).order_by("-created_at")
    for otp in candidates[:3]:
        if otp.is_expired:
            continue
        if hmac.compare_digest(otp.digest, _digest(code)):
            otp.attempts += 1
            otp.used = True
            otp.save(update_fields=["attempts", "used"])
            return True, otp
        otp.attempts += 1
        otp.save(update_fields=["attempts"])
        if otp.attempts >= settings.OTP_MAX_ATTEMPTS:
            otp.used = True
            otp.save(update_fields=["used"])
    return False, None


def send_otp_email(email, code, nama):
    subject = "Kode verifikasi untuk reset password"
    message = (
        f"Halo {nama},\n\n"
        f"Gunakan kode berikut untuk mereset password Anda:\n\n"
        f"    {code}\n\n"
        f"Kode berlaku {settings.OTP_LIFETIME_SECONDS // 60} menit "
        f"dan hanya dapat digunakan maksimal {settings.OTP_MAX_ATTEMPTS} kali percobaan.\n\n"
        f"Jika Anda tidak meminta reset password, abaikan email ini.\n"
        f"-- Secure Portal"
    )
    send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [email])


def find_user_by_username_or_email(value):
    if not value:
        return None
    return AppUser.objects.filter(username__iexact=value.strip()).first()