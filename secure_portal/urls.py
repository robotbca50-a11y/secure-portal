"""URL configuration for the secure portal."""

from django.contrib import admin
from django.http import HttpResponse
from django.shortcuts import redirect
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("accounts.urls")),
    path("dashboard/", include("dashboard.urls")),
    path(
        "robots.txt",
        lambda r: HttpResponse(
            "User-agent: *\nDisallow: /admin/\nDisallow: /dashboard/\n",
            content_type="text/plain",
        ),
    ),
]

# Beranda "/" -> login (atau dashboard bila sudah login). Menghilangkan 404
# di root sehingga siapa pun yang membuka domain root langsung diarahkan.
urlpatterns += [
    path(
        "",
        lambda request: redirect(
            "dashboard_home"
            if request.user.is_authenticated
            else "accounts_login"
        ),
    ),
]