"""Forms for login, registration, and OTP password reset."""

import re

from django import forms
from django.contrib.auth import authenticate
from django.contrib.auth.password_validation import validate_password
from django.core.validators import RegexValidator

from .models import AppUser

GMAIL_RE = r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@gmail\.com"
gmail_validator = RegexValidator(
    GMAIL_RE,
    message="Gmail yang dimasukkan tidak valid, gunakan format nama@gmail.com",
)


class LoginForm(forms.Form):
    username = forms.CharField(
        max_length=100,
        widget=forms.TextInput(
            attrs={
                "autocomplete": "username",
                "placeholder": "Masukkan username atau Gmail",
                "required": True,
            }
        ),
        label="Username / Gmail",
    )
    password = forms.CharField(
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "current-password",
                "placeholder": "Masukkan password",
                "required": True,
            }
        ),
        label="Password",
    )
    remember_me = forms.BooleanField(required=False, label="Remember me")


class RegisterForm(forms.ModelForm):
    password = forms.CharField(
        widget=forms.PasswordInput(
            attrs={"minlength": 12, "autocomplete": "new-password", "required": True}
        ),
        label="Password",
    )
    confirm_password = forms.CharField(
        widget=forms.PasswordInput(
            attrs={"minlength": 12, "autocomplete": "new-password", "required": True}
        ),
        label="Confirm Password",
    )

    class Meta:
        model = AppUser
        fields = ["first_name", "username"]
        labels = {"first_name": "Nama Lengkap"}
        widgets = {
            "first_name": forms.TextInput(
                attrs={"maxlength": 150, "placeholder": "Nama lengkap", "required": True}
            ),
            "username": forms.EmailInput(
                attrs={
                    "maxlength": 100,
                    "inputmode": "email",
                    "autocomplete": "email",
                    "placeholder": "nama@gmail.com",
                    "required": True,
                }
            ),
        }

    def clean_username(self):
        value = self.cleaned_data["username"].strip().lower()
        gmail_validator(value)
        if AppUser.objects.filter(username__iexact=value).exists():
            raise forms.ValidationError("Gmail ini sudah terdaftar.")
        return value

    def clean(self):
        cleaned = super().clean()
        p1 = cleaned.get("password")
        p2 = cleaned.get("confirm_password")
        if p1 and p2 and p1 != p2:
            self.add_error("confirm_password", "Password tidak sama.")
        if p1:
            validate_password(p1, user=None)
        return cleaned

    def save(self, commit=True):
        user = super().save(commit=False)
        user.set_password(self.cleaned_data["password"])
        user.email = user.username
        user.is_approved = False
        if commit:
            user.save()
        return user


class ForgotPasswordForm(forms.Form):
    email = forms.EmailField(
        widget=forms.EmailInput(
            attrs={
                "autocomplete": "email",
                "placeholder": "nama@gmail.com",
                "required": True,
            }
        ),
        label="Gmail terdaftar",
    )

    def clean_email(self):
        return self.cleaned_data["email"].strip().lower()


class OTPForm(forms.Form):
    otp = forms.CharField(
        min_length=6,
        max_length=6,
        widget=forms.TextInput(
            attrs={
                "autocomplete": "one-time-code",
                "inputmode": "numeric",
                "maxlength": 6,
                "pattern": r"\d{6}",
                "placeholder": "000000",
                "required": True,
            }
        ),
        label="Kode OTP",
    )

    def clean_otp(self):
        value = self.cleaned_data["otp"].strip()
        if not re.fullmatch(r"\d{6}", value):
            raise forms.ValidationError("Kode OTP harus 6 digit angka.")
        return value


class SetNewPasswordForm(forms.Form):
    new_password = forms.CharField(
        widget=forms.PasswordInput(
            attrs={"minlength": 12, "autocomplete": "new-password", "required": True}
        ),
        label="Password Baru",
    )
    confirm_password = forms.CharField(
        widget=forms.PasswordInput(
            attrs={"minlength": 12, "autocomplete": "new-password", "required": True}
        ),
        label="Ulangi Password Baru",
    )

    def clean(self):
        cleaned = super().clean()
        p1 = cleaned.get("new_password")
        p2 = cleaned.get("confirm_password")
        if p1 and p2 and p1 != p2:
            self.add_error("confirm_password", "Password tidak sama.")
        if p1:
            validate_password(p1, user=None)
        return cleaned