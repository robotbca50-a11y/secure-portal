from django.urls import path

from . import views

urlpatterns = [
    path("login", views.login_view, name="accounts_login"),
    path("login/", views.login_view),
    path("logout", views.logout_view, name="accounts_logout"),
    path("register", views.register_view, name="accounts_register"),
    path("forgot_password", views.forgot_password_view, name="accounts_forgot_password"),
    path("verify_otp", views.verify_otp_view, name="accounts_verify_otp"),
    path("reset_password", views.reset_password_view, name="accounts_reset_password"),
    path("security_report", views.security_headers_probe, name="accounts_security_report"),
]