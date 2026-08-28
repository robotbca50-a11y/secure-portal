"""Account models: custom user, OTP codes, and a security audit log."""

from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils import timezone


class AppUser(AbstractUser):
    """Staff user. Username is the registered Gmail address.

    ``is_approved`` gates access to the portal. Accounts created via the
    public registration form stay unapproved until a leader approves them.
    """

    is_approved = models.BooleanField(default=False)
    approved_by = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="approved_users",
    )
    approved_at = models.DateTimeField(null=True, blank=True)

    failed_login_attempts = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)

    created_ip = models.GenericIPAddressField(null=True, blank=True)

    def approve(self, approver):
        self.is_approved = True
        self.approved_by = approver
        self.approved_at = timezone.now()
        self.save(update_fields=["is_approved", "approved_by", "approved_at"])

    def lock(self, duration_seconds):
        self.locked_until = timezone.now() + timezone.timedelta(seconds=duration_seconds)
        self.save(update_fields=["locked_until"])

    def reset_failures(self):
        self.failed_login_attempts = 0
        self.locked_until = None
        self.save(update_fields=["failed_login_attempts", "locked_until"])

    @property
    def nama_lengkap(self):
        return f"{self.first_name} {self.last_name}".strip() or self.username

    def __str__(self):
        return self.username


class OTPCode(models.Model):
    """One-time password for password reset.

    Only the *digest* of the code is stored (SHA-256 of the 6 digit value),
    so a leaked database does not reveal usable codes.
    """

    user = models.ForeignKey(AppUser, on_delete=models.CASCADE, related_name="otp_codes")
    purpose = models.CharField(max_length=32, default="password_reset")
    digest = models.CharField(max_length=64)
    expires_at = models.DateTimeField()
    attempts = models.PositiveIntegerField(default=0)
    used = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    @property
    def is_expired(self):
        return timezone.now() > self.expires_at

    class Meta:
        indexes = [
            models.Index(fields=["purpose", "used", "-created_at"]),
        ]

    def __str__(self):
        return f"OTP {self.purpose} for {self.user}"


class SecurityEvent(models.Model):
    """Append-only audit log of security-relevant actions."""

    EVENT_CHOICES = [
        ("login_success", "Login berhasil"),
        ("login_failed", "Login gagal"),
        ("lockout", "Akun dikunci"),
        ("logout", "Logout"),
        ("register", "Registrasi akun"),
        ("otp_sent", "OTP dikirim"),
        ("otp_verified", "OTP terverifikasi"),
        ("otp_failed", "OTP salah"),
        ("password_reset", "Password direset"),
        ("approval", "Akun disetujui/ditolak"),
        ("session_ip_change", "Perubahan IP sesi"),
        ("blocked_inactive", "Akses akun non-aktif diblokir"),
    ]

    user = models.ForeignKey(
        AppUser,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="security_events",
    )
    event_type = models.CharField(max_length=32, choices=EVENT_CHOICES)
    ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    detail = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "-created_at"]),
            models.Index(fields=["-created_at"]),
        ]

    def __str__(self):
        return f"{self.get_event_type_display()} @ {self.created_at}"