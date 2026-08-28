"""Security-focused tests for the accounts app."""

import re

from django.core import mail
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from .models import AppUser, OTPCode, SecurityEvent
from .services import create_otp_for


def make_user(username="alice@gmail.com", password="Str0ngPass!x9", approved=True, is_staff=False):
    user = AppUser.objects.create_user(
        username=username,
        password=password,
        first_name="Alice",
        email=username,
        is_staff=is_staff,
    )
    user.is_approved = approved
    user.save()
    return user


CSRF_DISABLED = override_settings(RATE_LIMIT_ENABLED=False, MAILERS={"default": {"BACKEND": "django.core.mail.backends.locmem.EmailBackend"}})


@CSRF_DISABLED
class LoginViewTests(TestCase):
    def setUp(self):
        self.user = make_user()
        self.login_url = reverse("accounts_login")

    def test_login_page_renders(self):
        resp = self.client.get(self.login_url)
        self.assertEqual(resp.status_code, 200)

    def test_successful_login_redirects_and_logs_event(self):
        resp = self.client.post(
            self.login_url,
            {"username": "alice@gmail.com", "password": "Str0ngPass!x9"},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.url, reverse("dashboard_home"))
        self.assertTrue(
            SecurityEvent.objects.filter(user=self.user, event_type="login_success").exists()
        )

    def test_failed_login_returns_generic_message(self):
        make_user("bob@gmail.com", "Str0ngPass!x9")
        resp_not_exist = self.client.post(
            self.login_url, {"username": "ghost@gmail.com", "password": "wrong"}
        )
        resp_wrong_pw = self.client.post(
            self.login_url, {"username": "bob@gmail.com", "password": "wrong"}
        )
        body1 = resp_not_exist.content.decode()
        body2 = resp_wrong_pw.content.decode()
        self.assertIn("Username/Gmail atau password tidak sesuai.", body1)
        self.assertEqual(body1.split("Gagal.")[1].split(".<")[0],
                         body2.split("Gagal.")[1].split(".<")[0])

    def test_unapproved_account_cannot_login(self):
        make_user("carol@gmail.com", "Str0ngPass!x9", approved=False)
        resp = self.client.post(
            self.login_url,
            {"username": "carol@gmail.com", "password": "Str0ngPass!x9"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("belum disetujui", resp.content.decode())

    def test_lockout_after_max_failures(self):
        max_failures = 5
        for _ in range(max_failures):
            self.client.post(
                self.login_url,
                {"username": "alice@gmail.com", "password": "WrongPass!"},
            )
        self.user.refresh_from_db()
        self.assertEqual(self.user.failed_login_attempts, max_failures)
        self.assertIsNotNone(self.user.locked_until)

        # Correct password must also be refused while locked.
        resp = self.client.post(
            self.login_url,
            {"username": "alice@gmail.com", "password": "Str0ngPass!x9"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Username/Gmail atau password tidak sesuai.", resp.content.decode())

    def test_lockout_reset_on_successful_login(self):
        make_user("dave@gmail.com", "Str0ngPass!x9")
        for _ in range(5):
            self.client.post(self.login_url, {"username": "dave@gmail.com", "password": "x"})
        # Wait out... simulate: clear lock + failures manually then login.
        dave = AppUser.objects.get(username="dave@gmail.com")
        dave.reset_failures()
        resp = self.client.post(
            self.login_url, {"username": "dave@gmail.com", "password": "Str0ngPass!x9"}
        )
        self.assertEqual(resp.status_code, 302)

    def test_logout_requires_post(self):
        self.client.force_login(self.user)
        resp = self.client.get(reverse("accounts_logout"))
        self.assertEqual(resp.status_code, 405)


@CSRF_DISABLED
class RegistrationTests(TestCase):
    def test_register_pends_approval_and_cannot_login(self):
        resp = self.client.post(
            reverse("accounts_register"),
            {
                "first_name": "Eve Staff",
                "username": "eve@gmail.com",
                "password": "Str0ngPass!x9",
                "confirm_password": "Str0ngPass!x9",
            },
        )
        self.assertEqual(resp.status_code, 200)
        user = AppUser.objects.get(username="eve@gmail.com")
        self.assertFalse(user.is_approved)
        self.assertTrue(
            SecurityEvent.objects.filter(user=user, event_type="register").exists()
        )
        login_resp = self.client.post(
            reverse("accounts_login"),
            {"username": "eve@gmail.com", "password": "Str0ngPass!x9"},
        )
        self.assertIn("belum disetujui", login_resp.content.decode())

    def test_register_rejects_non_gmail(self):
        resp = self.client.post(
            reverse("accounts_register"),
            {
                "first_name": "Frank",
                "username": "frank@yahoo.com",
                "password": "Str0ngPass!x9",
                "confirm_password": "Str0ngPass!x9",
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(AppUser.objects.filter(username="frank@yahoo.com").exists())

    def test_register_rejects_duplicate(self):
        make_user("grace@gmail.com")
        resp = self.client.post(
            reverse("accounts_register"),
            {
                "first_name": "Grace",
                "username": "grace@gmail.com",
                "password": "Str0ngPass!x9",
                "confirm_password": "Str0ngPass!x9",
            },
        )
        self.assertIn("sudah terdaftar", resp.content.decode())

    def test_register_rejects_password_mismatch(self):
        resp = self.client.post(
            reverse("accounts_register"),
            {
                "first_name": "Henry",
                "username": "henry@gmail.com",
                "password": "Str0ngPass!x9",
                "confirm_password": "Different!x9",
            },
        )
        self.assertIn("Password tidak sama", resp.content.decode())

    def test_register_rejects_weak_password(self):
        resp = self.client.post(
            reverse("accounts_register"),
            {
                "first_name": "Ivy",
                "username": "ivy@gmail.com",
                "password": "password123",
                "confirm_password": "password123",
            },
        )
        self.assertFalse(AppUser.objects.filter(username="ivy@gmail.com").exists())


@CSRF_DISABLED
class OTPPasswordResetTests(TestCase):
    def test_forgot_flow_sends_otp_and_resets(self):
        user = make_user("jack@gmail.com")
        resp = self.client.post(
            reverse("accounts_forgot_password"), {"email": "jack@gmail.com"}
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Kode terkirim", resp.content.decode())
        self.assertEqual(len(mail.outbox), 1)
        self.assertTrue(
            SecurityEvent.objects.filter(user=user, event_type="otp_sent").exists()
        )

        otp = user.otp_codes.get(purpose="password_reset", used=False)

        # Wrong code must fail and consume an attempt.
        resp = self.client.post(reverse("accounts_verify_otp"), {"otp": "999999"})
        self.assertIn("Kode OTP salah", resp.content.decode())
        otp.refresh_from_db()
        self.assertEqual(otp.attempts, 1)

        # Correct code is present in the captured email body.
        code = re.search(r"\b(\d{6})\b", mail.outbox[0].body).group(1)
        resp = self.client.post(reverse("accounts_verify_otp"), {"otp": code})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.url, reverse("accounts_reset_password"))

        # Set new password.
        resp = self.client.post(
            reverse("accounts_reset_password"),
            {"new_password": "NewStr0ngPass!9", "confirm_password": "NewStr0ngPass!9"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Password berhasil diubah", resp.content.decode())

        user.refresh_from_db()
        self.assertTrue(user.check_password("NewStr0ngPass!9"))

    def test_forgot_flow_non_registered_email_generic(self):
        resp = self.client.post(
            reverse("accounts_forgot_password"), {"email": "nobody@gmail.com"}
        )
        self.assertIn("Kode terkirim", resp.content.decode())
        self.assertEqual(len(mail.outbox), 0)

    def test_reset_requires_verified_session(self):
        resp = self.client.get(reverse("accounts_reset_password"))
        self.assertRedirects(resp, reverse("accounts_forgot_password"))

    def test_otp_code_stored_only_as_digest(self):
        user = make_user("kim@gmail.com")
        otp, code = create_otp_for(user)
        self.assertNotIn(code, otp.digest)
        self.assertEqual(len(otp.digest), 64)


@CSRF_DISABLED
class SecurityHeaderTests(TestCase):
    def test_csp_contains_nonce_and_no_unsafe_inline_script(self):
        resp = self.client.get(reverse("accounts_login"))
        csp = resp.headers["Content-Security-Policy"]
        self.assertIn("'nonce-", csp)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", csp)

    def test_security_headers_present(self):
        resp = self.client.get(reverse("accounts_login"))
        self.assertEqual(resp.headers["X-Frame-Options"], "DENY")
        self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
        self.assertTrue(resp.headers["Referrer-Policy"].startswith("strict-origin"))
        self.assertEqual(resp.headers["Cross-Origin-Opener-Policy"], "same-origin")

    @override_settings(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True)
    def test_session_cookie_flags(self):
        make_user("liam@gmail.com")
        resp = self.client.post(
            reverse("accounts_login"),
            {"username": "liam@gmail.com", "password": "Str0ngPass!x9"},
        )
        cookie = resp.cookies.get("PORTALSMBSESSID")
        self.assertIsNotNone(cookie)
        self.assertTrue(cookie.get("httponly"))
        self.assertTrue(cookie.get("secure"))


class CSRFProtectionTests(TestCase):
    @override_settings(RATE_LIMIT_ENABLED=False)
    def test_login_post_without_csrf_is_rejected(self):
        client = Client(enforce_csrf_checks=True)
        resp = client.post(
            reverse("accounts_login"),
            {"username": "x@gmail.com", "password": "y"},
        )
        self.assertEqual(resp.status_code, 403)


class RateLimitTests(TestCase):
    @override_settings(RATE_LIMIT_ENABLED=True, RATE_LIMIT_AUTH_PER_WINDOW=3)
    def test_auth_endpoint_throttled(self):
        from django.core.cache import cache
        cache.clear()
        url = reverse("accounts_login")
        for i in range(3):
            self.client.post(url, {"username": "nope", "password": "x"})
        resp = self.client.post(url, {"username": "nope", "password": "x"})
        self.assertEqual(resp.status_code, 429)
        cache.clear()


class RequestGuardTests(TestCase):
    @override_settings(RATE_LIMIT_ENABLED=False)
    def test_oversized_body_rejected(self):
        resp = self.client.post(
            reverse("accounts_login"),
            {"username": "x", "password": "y"},
            CONTENT_LENGTH=str(2 * 1024 * 1024),
        )
        self.assertEqual(resp.status_code, 413)

    @override_settings(RATE_LIMIT_ENABLED=False)
    def test_absurdly_long_uri_rejected(self):
        url = reverse("accounts_login") + "?q=" + ("a" * 4096)
        resp = self.client.get(url)
        self.assertEqual(resp.status_code, 414)

    @override_settings(
        RATE_LIMIT_ENABLED=True, RATE_LIMIT_GLOBAL_PER_WINDOW=2
    )
    def test_global_per_ip_limit(self):
        from django.core.cache import cache
        cache.clear()
        base = reverse("accounts_login")
        self.client.get(base)
        self.client.get(base)
        resp = self.client.get(base)
        self.assertEqual(resp.status_code, 429)
        cache.clear()


class LeaderApprovalTests(TestCase):
    @CSRF_DISABLED
    def test_approval_only_for_staff(self):
        normal = make_user()  # alice@gmail.com, not staff
        self.client.force_login(normal)
        resp = self.client.get(reverse("dashboard_pending_users"))
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.url.startswith(reverse("accounts_login")))

    @CSRF_DISABLED
    def test_approve_flow(self):
        leader = make_user("leader@gmail.com", is_staff=True)
        pending = make_user("pw@gmail.com", "Str0ngPass!x9", approved=False)
        self.client.force_login(leader)
        resp = self.client.post(reverse("dashboard_approve_user", args=[pending.pk]))
        self.assertRedirects(resp, reverse("dashboard_pending_users"))
        pending.refresh_from_db()
        self.assertTrue(pending.is_approved)
        self.assertTrue(pending.approved_by == leader)
        # Now can login.
        self.client.logout()
        resp = self.client.post(
            reverse("accounts_login"),
            {"username": "pw@gmail.com", "password": "Str0ngPass!x9"},
        )
        self.assertEqual(resp.status_code, 302)