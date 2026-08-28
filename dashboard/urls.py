from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="dashboard_home"),
    path("pendings", views.pending_users, name="dashboard_pending_users"),
    path("pendings/<int:pk>/approve", views.approve_user, name="dashboard_approve_user"),
    path("pendings/<int:pk>/reject", views.reject_user, name="dashboard_reject_user"),
]