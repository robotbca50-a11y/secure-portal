"""Secure staff portal settings - hardened by default.

Production rules:
  * ALWAYS define DJANGO_SECRET_KEY in .env (site won't hard-fail without it,
    but you MUST set it before going live).
  * Run with DJANGO_DEBUG=False and DJANGO_ALLOWED_HOSTS filled in.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def env(name, default=None):
    return os.environ.get(name, default)


# ---------------------------------------------------------------------------
# Core
# ---------------------------------------------------------------------------
SECRET_KEY = env("DJANGO_SECRET_KEY", "dev-insecure-secret-change-me-in-env")
DEBUG = env("DJANGO_DEBUG", "False") == "True"

ALLOWED_HOSTS = [
    h.strip()
    for h in env("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
    if h.strip()
]
CSRF_TRUSTED_ORIGINS = [
    o.strip()
    for o in env(
        "DJANGO_CSRF_TRUSTED_ORIGINS",
        "http://localhost:8000,http://127.0.0.1:8000",
    ).split(",")
    if o.strip()
]

# Render selalu mengirim host *.onrender.com dan menamai ulang servis
# (secure-portal-1, -2, ...). Izinkan subdomain tersebut SELALU, apa pun
# nilai env yang diisi di dashboard, supaya deploy tidak pernah digagalkan
# oleh ALLOWED_HOSTS. Matikan lewat env bila self-host di luar Render.
if env("AUTO_ALLOW_ONRENDER", "True") == "True":
    ALLOWED_HOSTS.append(".onrender.com")
    CSRF_TRUSTED_ORIGINS.append("https://*.onrender.com")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts.apps.AccountsConfig",
    "dashboard.apps.DashboardConfig",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "secure_portal.security.requestguard.RequestGuardMiddleware",
    "secure_portal.security.headers.SecurityHeadersMiddleware",
    "secure_portal.security.csp.CSPNonceMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "secure_portal.security.ratelimit.RateLimitMiddleware",
    "accounts.middleware.SessionSecurityMiddleware",
]

ROOT_URLCONF = "secure_portal.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "secure_portal.wsgi.application"
ASGI_APPLICATION = "secure_portal.asgi.application"

# ---------------------------------------------------------------------------
# Database: SQLite produksi-grade (default) atau PostgreSQL (via .env).
# SQLite memakai WAL + synchronous=FULL + IMMEDIATE transaction + busy timeout
# sehingga layak produksi untuk beban single-writer. Untuk skala multi-writer
# besar gunakan DB_ENGINE=postgres.
# ---------------------------------------------------------------------------
_SQLITE_TIMEOUT = int(env("DB_TIMEOUT", 30))
_SQLITE_INIT = (
    "PRAGMA journal_mode=WAL;"
    "PRAGMA synchronous=FULL;"
    "PRAGMA journal_size_limit=67108864;"
    "PRAGMA wal_autocheckpoint=1000;"
    "PRAGMA temp_store=MEMORY;"
    "PRAGMA trusted_schema=OFF;"
)

if env("DATABASE_URL"):
    import dj_database_url

    _db = dj_database_url.parse(
        env("DATABASE_URL"),
        conn_max_age=int(env("DB_CONN_MAX_AGE", 60)),
        ssl_require=False,
    )
    _db["CONN_HEALTH_CHECKS"] = True
    DATABASES = {"default": _db}
elif env("DB_ENGINE", "sqlite").lower() == "postgres":
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": env("DB_NAME", "secure_portal"),
            "USER": env("DB_USER", "postgres"),
            "PASSWORD": env("DB_PASSWORD", ""),
            "HOST": env("DB_HOST", "127.0.0.1"),
            "PORT": env("DB_PORT", "5432"),
            "CONN_MAX_AGE": int(env("DB_CONN_MAX_AGE", 60)),
            "CONN_HEALTH_CHECKS": True,
            "OPTIONS": {"sslmode": env("DB_SSLMODE", "prefer")},
        }
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": env("DB_NAME", str(BASE_DIR / "db.sqlite3")),
            "OPTIONS": {
                "timeout": _SQLITE_TIMEOUT,
                "transaction_mode": "IMMEDIATE",  # ambil write-lock sejak awal transaksi (cegah "database is locked")
                "init_command": _SQLITE_INIT,
            },
        }
    }

# ---------------------------------------------------------------------------
# Auth: custom user + Argon2-first hashing
# ---------------------------------------------------------------------------
AUTH_USER_MODEL = "accounts.AppUser"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
]

# ---------------------------------------------------------------------------
# Session & cookie security
# ---------------------------------------------------------------------------
SESSION_COOKIE_NAME = "PORTALSMBSESSID"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = env("COOKIE_SECURE", "False") == "True"
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_EXPIRE_AT_BROWSER_CLOSE = False
# Redirected to DJANGO_SESSION_AGE (seconds); default 8 hours, sliding.
SESSION_COOKIE_AGE = int(env("SESSION_AGE_SECONDS", 60 * 60 * 8))
SESSION_SAVE_EVERY_REQUEST = True  # enables sliding expiration

CSRF_COOKIE_HTTPONLY = False  # read by JS is not required; keep False is safer for UX, still not exposed via DOM.
CSRF_COOKIE_SECURE = env("COOKIE_SECURE", "False") == "True"
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_USE_SESSIONS = True  # CSRF token lives inside session, not a separate cookie

# ---------------------------------------------------------------------------
# Security middleware (django.middleware.security.SecurityMiddleware)
# ---------------------------------------------------------------------------
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
SECURE_SSL_REDIRECT = env("SECURE_SSL_REDIRECT", "False") == "True"
SECURE_HSTS_SECONDS = int(env("HSTS_SECONDS", 0))
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# ---------------------------------------------------------------------------
# Login / throttle policy
# ---------------------------------------------------------------------------
LOGIN_URL = "accounts_login"
LOGIN_REDIRECT_URL = "dashboard_home"
LOGOUT_REDIRECT_URL = "accounts_login"

LOGIN_MAX_FAILURES_BEFORE_LOCK = int(env("LOGIN_MAX_FAILURES_BEFORE_LOCK", 5))
LOGIN_LOCKOUT_SECONDS = int(env("LOGIN_LOCKOUT_SECONDS", 60 * 15))
OTP_MAX_ATTEMPTS = int(env("OTP_MAX_ATTEMPTS", 5))
OTP_LIFETIME_SECONDS = int(env("OTP_LIFETIME_SECONDS", 60 * 10))
RATE_LIMIT_WINDOW_SECONDS = int(env("RATE_LIMIT_WINDOW_SECONDS", 300))
RATE_LIMIT_AUTH_PER_WINDOW = int(env("RATE_LIMIT_AUTH_PER_WINDOW", 10))
RATE_LIMIT_GLOBAL_PER_WINDOW = int(env("RATE_LIMIT_GLOBAL_PER_WINDOW", 300))
RATE_LIMIT_ENABLED = env("RATE_LIMIT_ENABLED", "True") == "True"
RATE_LIMIT_TRUST_PROXY = env("RATE_LIMIT_TRUST_PROXY", "False") == "True"
RATE_LIMIT_TRUST_CF = env("RATE_LIMIT_TRUST_CF", "False") == "True"

# Request guard: reject oversized bodies / absurd URIs before views run.
REQUEST_MAX_BODY_BYTES = int(env("REQUEST_MAX_BODY_BYTES", 1_048_576))  # 1 MB
REQUEST_MAX_URL_LENGTH = int(env("REQUEST_MAX_URL_LENGTH", 2048))

# ---------------------------------------------------------------------------
# Email (OTP). Default: console backend prints to terminal for local demo.
# Set MAILER_BACKEND=smtp and the SMTP_* vars in .env for production.
# ---------------------------------------------------------------------------
if env("MAILER_BACKEND", "console").lower() == "smtp":
    MAILERS = {
        "default": {
            "BACKEND": "django.core.mail.backends.smtp.EmailBackend",
            "OPTIONS": {
                "host": env("SMTP_HOST", "smtp.gmail.com"),
                "port": int(env("SMTP_PORT", 587)),
                "username": env("SMTP_USER", ""),
                "password": env("SMTP_PASSWORD", ""),
                "use_tls": env("SMTP_USE_TLS", "True") == "True",
                "timeout": 15,
            },
        }
    }
else:
    MAILERS = {
        "default": {
            "BACKEND": "django.core.mail.backends.console.EmailBackend",
        }
    }

DEFAULT_FROM_EMAIL = env("DEFAULT_FROM_EMAIL", "noreply@secure-portal.local")

# ---------------------------------------------------------------------------
# i18n / static
# ---------------------------------------------------------------------------
LANGUAGE_CODE = "id"
TIME_ZONE = "Asia/Jakarta"
USE_I18N = True

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
# WhiteNoise: CSS/JS disajikan sendiri oleh WSGI (waitress) saat DEBUG=False.
# CompressedStaticFilesStorage = di-gzip + cache-control, tanpa manifest
# ber-nama-hash (lebih sederhana & tidak membuat tes gagal bila belum collectstatic).
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedStaticFilesStorage"},
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ---------------------------------------------------------------------------
# Logging (security-relevant events land in logs/security.log)
# ---------------------------------------------------------------------------
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "[{asctime}] {levelname} {name} {message}",
            "style": "{",
        },
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "verbose"},
        "security_file": {
            "class": "logging.handlers.RotatingFileHandler",
            "filename": LOG_DIR / "security.log",
            "maxBytes": 5 * 1024 * 1024,
            "backupCount": 5,
            "formatter": "verbose",
            "encoding": "utf-8",
        },
    },
    "root": {"handlers": ["console"], "level": "INFO"},
    "loggers": {
        "security": {
            "handlers": ["console", "security_file"],
            "level": "INFO",
            "propagate": False,
        },
    },
}