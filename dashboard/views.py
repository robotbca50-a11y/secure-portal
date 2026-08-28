"""Dashboard views for staff and leaders."""

from django.contrib.auth.decorators import login_required, user_passes_test
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from accounts.models import AppUser, SecurityEvent
from accounts.security import log_security_event


def _is_leader(user):
    return user.is_authenticated and user.is_approved and user.is_staff


@login_required
def home(request):
    if not request.user.is_approved:
        return render(request, "dashboard/pending.html", {"status": 403})
    recent = SecurityEvent.objects.filter(user=request.user)[:10]
    return render(request, "dashboard/home.html", {"recent_events": recent})


@login_required
@user_passes_test(_is_leader)
def pending_users(request):
    pendings = AppUser.objects.filter(is_approved=False, is_active=True)
    return render(request, "dashboard/pendings.html", {"pendings": pendings})


@require_http_methods(["POST"])
@login_required
@user_passes_test(_is_leader)
def approve_user(request, pk):
    target = get_object_or_404(AppUser, pk=pk, is_approved=False)
    target.approve(request.user)
    log_security_event(
        request, "approval", user=target, detail=f"disetujui oleh {request.user.username}"
    )
    return redirect("dashboard_pending_users")


@require_http_methods(["POST"])
@login_required
@user_passes_test(_is_leader)
def reject_user(request, pk):
    target = get_object_or_404(AppUser, pk=pk, is_approved=False)
    target.is_active = False
    target.save(update_fields=["is_active"])
    log_security_event(
        request, "approval", user=target, detail=f"ditolak oleh {request.user.username}"
    )
    return redirect("dashboard_pending_users")