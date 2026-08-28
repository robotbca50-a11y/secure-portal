from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from .models import AppUser, OTPCode, SecurityEvent


@admin.register(AppUser)
class AppUserAdmin(UserAdmin):
    list_display = ("username", "nama_lengkap", "is_approved", "is_staff", "is_active", "last_login")
    list_filter = ("is_approved", "is_staff", "is_active")
    search_fields = ("username", "first_name", "last_name")
    fieldsets = UserAdmin.fieldsets + (
        ("Portal", {"fields": ("is_approved", "approved_by", "approved_at")}),
    )


@admin.register(OTPCode)
class OTPCodeAdmin(admin.ModelAdmin):
    list_display = ("user", "purpose", "created_at", "expires_at", "attempts", "used")
    search_fields = ("user__username",)


@admin.register(SecurityEvent)
class SecurityEventAdmin(admin.ModelAdmin):
    list_display = ("created_at", "event_type", "user", "ip")
    list_filter = ("event_type",)
    search_fields = ("user__username", "ip")
    date_hierarchy = "created_at"
    readonly_fields = ["user", "event_type", "ip", "user_agent", "detail", "created_at"]