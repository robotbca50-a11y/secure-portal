"""Authentication views: login, logout, register, OTP password reset."""

import secrets

from django.conf import settings
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.hashers import make_password
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .forms import (
    ForgotPasswordForm,
    LoginForm,
    OTPForm,
    RegisterForm,
    SetNewPasswordForm,
)
from .security import get_client_ip, log_security_event
from .services import (
    create_otp_for,
    find_user_by_username_or_email,
    send_otp_email,
    verify_otp,
)

GENERIC_AUTH_ERROR = "Username/Gmail atau password tidak sesuai."

REMEMBER_ME_SECONDS = 60 * 60 * 24 * 30


def login_view(request):
    if request.user.is_authenticated:
        return redirect(settings.LOGIN_REDIRECT_URL)

    form = LoginForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        username = form.cleaned_data["username"].strip()
        password = form.cleaned_data["password"]
        user = find_user_by_username_or_email(username)

        # Lockout check happens regardless of password correctness so the
        # message stays identical (no account enumeration oracle).
        if user and user.locked_until and user.locked_until > timezone.now():
            log_security_event(
                request, "lockout", user=user, detail="percobaan login saat terkunci"
            )
            return render(
                request,
                "accounts/login.html",
                {"form": form, "error": GENERIC_AUTH_ERROR, "status_code": 423},
            )

        auth_user = authenticate(
            request, username=(user.username if user else username), password=password
        )

        if auth_user is None:
            if user:
                user.failed_login_attempts += 1
                attempts = user.failed_login_attempts
                if attempts >= settings.LOGIN_MAX_FAILURES_BEFORE_LOCK:
                    user.lock(settings.LOGIN_LOCKOUT_SECONDS)
                    log_security_event(
                        request,
                        "lockout",
                        user=user,
                        detail=f"dikunci setelah {attempts} kegagalan",
                    )
                else:
                    log_security_event(request, "login_failed", user=user, detail=f"percobaan ke-{attempts}")
                user.save(update_fields=["failed_login_attempts", "locked_until"])
            return render(
                request,
                "accounts/login.html",
                {"form": form, "error": GENERIC_AUTH_ERROR},
            )

        if not auth_user.is_approved:
            log_security_event(request, "blocked_inactive", user=auth_user)
            return render(
                request,
                "accounts/login.html",
                {
                    "form": form,
                    "error": "Akun Anda belum disetujui. Hubungi Leader atau CS Anda.",
                },
            )

        # Success path.
        auth_user.reset_failures()
        login(request, auth_user)
        request.session.set_expiry(
            REMEMBER_ME_SECONDS if form.cleaned_data.get("remember_me") else None
        )
        request.session["_session_ip"] = get_client_ip(request)
        log_security_event(request, "login_success", user=auth_user)
        return redirect(settings.LOGIN_REDIRECT_URL)

    return render(request, "accounts/login.html", {"form": form})


@require_http_methods(["POST"])
@login_required
def logout_view(request):
    user = request.user
    logout(request)
    log_security_event(request, "logout", user=user)
    return redirect(settings.LOGOUT_REDIRECT_URL)


def register_view(request):
    if request.user.is_authenticated:
        return redirect(settings.LOGIN_REDIRECT_URL)

    form = RegisterForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        user.created_ip = get_client_ip(request)
        user.save(update_fields=["created_ip"])
        log_security_event(request, "register", user=user)
        return render(
            request,
            "accounts/register_done.html",
            {"registered": True},
        )
    return render(request, "accounts/register.html", {"form": form})


def forgot_password_view(request):
    form = ForgotPasswordForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        email = form.cleaned_data["email"]
        user = find_user_by_username_or_email(email)
        nonce = secrets.token_urlsafe(32)

        if user:
            otp, code = create_otp_for(user)
            send_otp_email(email, code, user.nama_lengkap)
            log_security_event(request, "otp_sent", user=user)
            request.session["pw_reset_email"] = user.username
            request.session["pw_reset_nonce"] = nonce
        else:
            # Same response either way: prevents account enumeration.
            log_security_event(request, "otp_sent", detail=f"email tidak terdaftar: {email}")
            request.session.pop("pw_reset_email", None)

        return render(
            request,
            "accounts/forgot_sent.html",
            {"generic": True},
        )
    return render(request, "accounts/forgot_password.html", {"form": form})


def verify_otp_view(request):
    email = request.session.get("pw_reset_email")
    if not email:
        return redirect("accounts_forgot_password")

    user = find_user_by_username_or_email(email)
    if not user:
        request.session.pop("pw_reset_email", None)
        return redirect("accounts_forgot_password")

    form = OTPForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        ok, _otp = verify_otp(user, "password_reset", form.cleaned_data["otp"])
        if ok:
            request.session["pw_reset_verified"] = True
            log_security_event(request, "otp_verified", user=user)
            return redirect("accounts_reset_password")
        log_security_event(request, "otp_failed", user=user)
        return render(
            request,
            "accounts/otp.html",
            {"form": form, "error": "Kode OTP salah, kedaluwarsa, atau sudah dipakai."},
        )
    return render(request, "accounts/otp.html", {"form": form, "email": email})


def reset_password_view(request):
    if not request.session.get("pw_reset_email") or not request.session.get("pw_reset_verified"):
        return redirect("accounts_forgot_password")

    email = request.session["pw_reset_email"]
    user = find_user_by_username_or_email(email)
    if not user:
        return redirect("accounts_forgot_password")

    form = SetNewPasswordForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user.password = make_password(form.cleaned_data["new_password"])
        user.save(update_fields=["password"])
        user.reset_failures()
        log_security_event(request, "password_reset", user=user)
        request.session.pop("pw_reset_email", None)
        request.session.pop("pw_reset_nonce", None)
        request.session.pop("pw_reset_verified", None)
        return render(request, "accounts/reset_done.html")
    return render(request, "accounts/reset_password.html", {"form": form})


def security_headers_probe(request):
    """Development-only helper to display the security headers under test."""
    return render(request, "accounts/security_report.html")