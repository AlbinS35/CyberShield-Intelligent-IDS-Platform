"""
CyberShield Core Django Settings
PostgreSQL, Redis, JWT, CORS, Channels, Celery, and RBAC configuration.
Uses python-decouple for type-safe environment variable loading.
"""

import os
from pathlib import Path
from datetime import timedelta
from decouple import config

BASE_DIR = Path(__file__).resolve().parent.parent

import os as _os
import sys as _sys

def _parse_bool_env(value, default: bool = False) -> bool:
    """Safely parse boolean env strings without crashing on non-standard OS values like DEBUG=release."""
    if isinstance(value, bool):
        return value
    text = str(value if value is not None else "").strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", "release", "prod", "production"}:
        return False
    return default


# ─── Security ────────────────────────────────────────────────────────────────
SECRET_KEY = config("DJANGO_SECRET_KEY", default="CHANGE_ME_IN_PRODUCTION_USE_ENV_VAR")
_raw_debug = config("DJANGO_DEBUG", default=None)
if _raw_debug is None:
    _raw_debug = config("DEBUG", default="False")
DEBUG = _parse_bool_env(_raw_debug, default=False)
ENABLE_SEED_ENDPOINT = _parse_bool_env(config("ENABLE_SEED_ENDPOINT", default="False"), default=False)

# Accept ALLOWED_HOSTS as either space-separated or comma-separated in .env
_raw_allowed_hosts = config("ALLOWED_HOSTS", default="").strip()
if _raw_allowed_hosts:
    ALLOWED_HOSTS = [h.strip() for h in _raw_allowed_hosts.replace(",", " ").split() if h.strip()]
else:
    ALLOWED_HOSTS = ["localhost", "127.0.0.1"]
    _render_host = _os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
    if _render_host and _render_host not in ALLOWED_HOSTS:
        ALLOWED_HOSTS.append(_render_host)

if "test" in _sys.argv and "testserver" not in ALLOWED_HOSTS:
    ALLOWED_HOSTS.append("testserver")


# ─── Applications ─────────────────────────────────────────────────────────────
DJANGO_APPS = [
    "daphne",
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
]

THIRD_PARTY_APPS = [
    "rest_framework",
    "rest_framework_simplejwt",
    "rest_framework_simplejwt.token_blacklist",
    "corsheaders",
    "django_filters",
    "channels",
    "django_celery_beat",
    "drf_spectacular",
]

LOCAL_APPS = [
    "authentication",
    "ingestion",
    "detection",
    "forensics",
    "core",           # Normalized tbl_ schema: 7 canonical IDS models
]

INSTALLED_APPS = DJANGO_APPS + THIRD_PARTY_APPS + LOCAL_APPS

# ─── Middleware ───────────────────────────────────────────────────────────────
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",      # Serve static files efficiently
    "corsheaders.middleware.CorsMiddleware",          # Must be before CommonMiddleware
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "cybershield_core.middleware.AuditLogMiddleware",
]

ROOT_URLCONF = "cybershield_core.urls"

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

# ─── ASGI / Django Channels ───────────────────────────────────────────────────
ASGI_APPLICATION = "cybershield_core.asgi.application"

REDIS_URL = config("REDIS_URL", default="redis://localhost:6379/0")
_channel_hosts = [REDIS_URL]
if REDIS_URL.startswith("rediss://") and "ssl_cert_reqs" not in REDIS_URL:
    sep = "&" if "?" in REDIS_URL else "?"
    _channel_hosts = [f"{REDIS_URL}{sep}ssl_cert_reqs=none"]

CHANNEL_LAYERS = {
    "default": {
        "BACKEND": "channels_redis.core.RedisChannelLayer",
        "CONFIG": {
            "hosts": _channel_hosts,
        },
    },
}

# ─── Redis Streams Telemetry Ingestion (Phase 2) ─────────────────────────────
USE_REDIS_STREAMS = _parse_bool_env(config("USE_REDIS_STREAMS", default="False"), default=False)
INGESTION_STREAM_KEY = config("INGESTION_STREAM_KEY", default="cybershield:telemetry:stream")
INGESTION_STREAM_GROUP = config("INGESTION_STREAM_GROUP", default="cybershield-workers")
INGESTION_STREAM_MAXLEN = max(100, config("INGESTION_STREAM_MAXLEN", default=10000, cast=int))

# ─── Database — PostgreSQL / Supabase / Neon support ─────────────────────────
import dj_database_url
_db_url = config("DATABASE_URL", default="postgres://cybershield_user:cybershield_pass@localhost:5432/cybershield_db")
_ssl_required = any(provider in _db_url.lower() for provider in ("supabase", "neon.tech", "pooler"))
_db_config = dj_database_url.config(
    default=_db_url,
    conn_max_age=600,
)
# dj-database-url v2+ removed ssl_require; pass SSL via OPTIONS instead
if _ssl_required:
    _db_config.setdefault("OPTIONS", {})["sslmode"] = "require"

# PgBouncer transaction pooling (e.g. Supabase pooler port 6543) breaks server-side cursors
def _uses_pgbouncer_pooler(db_url: str) -> bool:
    """Return True if the Postgres URL targets PgBouncer / Supabase transaction pooler."""
    lower = (db_url or "").lower()
    return ":6543" in lower or "pooler" in lower or "pgbouncer=true" in lower


_raw_disable_cursors = config("DISABLE_SERVER_SIDE_CURSORS", default=None)
if _raw_disable_cursors is not None:
    _db_config["DISABLE_SERVER_SIDE_CURSORS"] = _parse_bool_env(_raw_disable_cursors, default=False)
elif _uses_pgbouncer_pooler(_db_url):
    _db_config["DISABLE_SERVER_SIDE_CURSORS"] = True

DATABASES = {"default": _db_config}

# Number of trusted reverse proxies in front of Django (0 = use REMOTE_ADDR only)
TRUSTED_PROXY_COUNT = max(0, config("TRUSTED_PROXY_COUNT", default=0, cast=int))

# ─── Cache Backend ────────────────────────────────────────────────────────────
def _build_cache_config(redis_url: str, is_testing: bool = False) -> dict:
    """Return RedisCache config when REDIS_URL is configured (outside tests), else LocMemCache."""
    if redis_url and not is_testing:
        cache_cfg = {
            "BACKEND": "cybershield_core.cache_backend.ResilientRedisCache",
            "LOCATION": redis_url,
        }
        if redis_url.startswith("rediss://"):
            cache_cfg["OPTIONS"] = {"ssl_cert_reqs": None}
        return {"default": cache_cfg}
    return {
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "cybershield-cache",
        }
    }


_raw_redis_url = config("REDIS_URL", default="").strip()
CACHES = _build_cache_config(_raw_redis_url, is_testing=("test" in _sys.argv))

# ─── Custom User Model ────────────────────────────────────────────────────────
AUTH_USER_MODEL = "authentication.User"

# ─── Authentication Backends ──────────────────────────────────────────────────
AUTHENTICATION_BACKENDS = [
    "django.contrib.auth.backends.ModelBackend",       # Standard Django auth
]

# ─── Password Hashing ─────────────────────────────────────────────────────────
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
]

# ─── Password Validation ──────────────────────────────────────────────────────
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {
            "min_length": 10,
        }
    },
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
]

# ─── REST Framework + JWT ─────────────────────────────────────────────────────
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": (
        "authentication.authenticate.CookieJWTAuthentication",
    ),
    "DEFAULT_PERMISSION_CLASSES": (
        "rest_framework.permissions.IsAuthenticated",
    ),
    "DEFAULT_FILTER_BACKENDS": [
        "django_filters.rest_framework.DjangoFilterBackend",
        "rest_framework.filters.SearchFilter",
        "rest_framework.filters.OrderingFilter",
    ],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 25,
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_THROTTLE_CLASSES": [
        "cybershield_core.throttles.TrustedIPAnonRateThrottle",
        "cybershield_core.throttles.TrustedIPUserRateThrottle",
    ],
    "NUM_PROXIES": TRUSTED_PROXY_COUNT,
    "DEFAULT_THROTTLE_RATES": {
        "anon": config("DRF_ANON_THROTTLE_RATE", default="100/day"),
        "user": config("DRF_USER_THROTTLE_RATE", default="10000/day"),
        "login_attempts": "5/minute",
        # Public registration rate-limit: prevents automated tenant flooding
        # and bulk account-generation attacks (10 registrations per IP per hour).
        "registration": "10/hour",
        "agent_poll": config("DRF_AGENT_POLL_THROTTLE_RATE", default="120/minute"),
        "password_reset_ip": config("DRF_PASSWORD_RESET_IP_RATE", default="3/hour"),
        "password_reset_email": config("DRF_PASSWORD_RESET_EMAIL_RATE", default="3/hour"),
    }
}

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(hours=1),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=7),
    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,
    "ALGORITHM": "HS256",
    "SIGNING_KEY": SECRET_KEY,
    "AUTH_HEADER_TYPES": ("Bearer",),
    "USER_ID_FIELD": "id",
    "USER_ID_CLAIM": "user_id",
    "TOKEN_REFRESH_SERIALIZER": "authentication.serializers.CyberShieldTokenRefreshSerializer",
}

# ─── CORS Configuration ───────────────────────────────────────────────────────
CORS_ALLOW_ALL_ORIGINS = False
CORS_ALLOW_CREDENTIALS = True

_frontend_url = config("FRONTEND_URL", default="").strip().rstrip("/")  # e.g. https://cybershield.vercel.app
_raw_cors_origins = config("CORS_ALLOWED_ORIGINS", default="").strip()
if _raw_cors_origins:
    _cors_origins = [
        o.strip().rstrip("/")
        for o in _raw_cors_origins.replace(",", " ").split()
        if o.strip()
    ]
else:
    _cors_origins = [
        "http://localhost:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:5174",
    ]

if _frontend_url and _frontend_url not in _cors_origins:
    _cors_origins.append(_frontend_url)

CORS_ALLOWED_ORIGINS = _cors_origins

_csrf_origins = [
    "http://localhost:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:5174",
]
if _frontend_url and _frontend_url not in _csrf_origins:
    _csrf_origins.append(_frontend_url)
for _origin in _cors_origins:
    if _origin not in _csrf_origins:
        _csrf_origins.append(_origin)
CSRF_TRUSTED_ORIGINS = _csrf_origins
CORS_ALLOW_HEADERS = [
    "accept",
    "accept-encoding",
    "authorization",
    "content-type",
    "dnt",
    "origin",
    "user-agent",
    "x-csrftoken",
    "x-requested-with",
]

# ─── Celery ───────────────────────────────────────────────────────────────────
import ssl as _ssl
_celery_redis_url = config("REDIS_URL", default="redis://localhost:6379/0")
if _celery_redis_url.startswith("rediss://"):
    if "ssl_cert_reqs" not in _celery_redis_url:
        sep = "&" if "?" in _celery_redis_url else "?"
        _celery_redis_url += f"{sep}ssl_cert_reqs=CERT_NONE"
    CELERY_BROKER_USE_SSL = {"ssl_cert_reqs": _ssl.CERT_NONE}
    CELERY_REDIS_BACKEND_USE_SSL = {"ssl_cert_reqs": _ssl.CERT_NONE}

CELERY_BROKER_URL = _celery_redis_url
CELERY_RESULT_BACKEND = _celery_redis_url
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_TIMEZONE = "Asia/Kolkata"
CELERY_BEAT_SCHEDULER = "django_celery_beat.schedulers:DatabaseScheduler"

# ── Free-tier cloud optimisation: run tasks in-process when no worker exists ──
# On Render free tier there is no separate Celery worker container.
# Setting ALWAYS_EAGER=True executes every Celery task synchronously inside the
# Uvicorn/Django request cycle so ML scoring, ingestion, and playbooks all fire.
# For paid deployments with a real worker, remove / set to False.
CELERY_TASK_ALWAYS_EAGER = config("CELERY_TASK_ALWAYS_EAGER", default=True, cast=bool)
CELERY_TASK_EAGER_PROPAGATES = False

# ─── OpenAPI / Swagger ────────────────────────────────────────────────────────
SPECTACULAR_SETTINGS = {
    "TITLE": "CyberShield API",
    "DESCRIPTION": (
        "Intelligent Intrusion Detection, Prevention, and Digital Forensics Platform. "
        "Includes normalized tbl_ schema endpoints for telemetry ingestion, asset "
        "management, forensic case vault, and automated containment playbooks."
    ),
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "COMPONENT_SPLIT_REQUEST": True,
}

# ─── Static & Media ───────────────────────────────────────────────────────────
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
# Django 4.2+ replaced STATICFILES_STORAGE with the STORAGES dict
STORAGES = {
    "default": {
        "BACKEND": "django.core.files.storage.FileSystemStorage",
    },
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage",
    },
}
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"

# ─── Production Security (enabled when DEBUG=False) ───────────────────────────
if not DEBUG:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_SSL_REDIRECT = False   # Render handles SSL termination upstream
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True

# ─── Default primary key ─────────────────────────────────────────────────────
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ─── Internationalization ─────────────────────────────────────────────────────
LANGUAGE_CODE = "en-us"
TIME_ZONE = "Asia/Kolkata"
USE_I18N = True
USE_TZ = True

# Email Configuration for Password Reset
EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend'
DEFAULT_FROM_EMAIL = 'noreply@cybershield.demo'

# ─── ML Model Manifest & Auto-Containment Allowlist ───────────────────────────
MODEL_MANIFEST = config("MODEL_MANIFEST", default="suricata16_manifest.json").strip()
MODEL_ALLOW_FALLBACK = _parse_bool_env(
    config("MODEL_ALLOW_FALLBACK", default="False"), default=False
)
_raw_auto_contain_classes = config(
    "AUTO_CONTAIN_CLASSES", default="DOS_DDOS,BRUTEFORCE"
)
AUTO_CONTAIN_CLASSES = [
    c.strip().upper()
    for c in _raw_auto_contain_classes.split(",")
    if c.strip()
]
AUTO_BLOCK_TTL_MINUTES = max(
    1,
    min(1440, config("AUTO_BLOCK_TTL_MINUTES", default=60, cast=int)),
)
AUTO_BLOCK_MAX_ACTIVE = max(
    1,
    config("AUTO_BLOCK_MAX_ACTIVE", default=200, cast=int),
)
_raw_platform_ips = config("PLATFORM_OWN_IPS", default="").strip()
PLATFORM_OWN_IPS = [p.strip() for p in _raw_platform_ips.replace(",", " ").split() if p.strip()]
_raw_private_block_cidrs = config("PRIVATE_BLOCK_ALLOWED_CIDRS", default="").strip()
PRIVATE_BLOCK_ALLOWED_CIDRS = [
    c.strip() for c in _raw_private_block_cidrs.replace(",", " ").split() if c.strip()
]
_raw_stage2_mode = config("STAGE2_MODE", default="off").strip().lower()
STAGE2_MODE = _raw_stage2_mode if _raw_stage2_mode in {"off", "shadow", "active"} else "off"
_raw_stage2_policy = config("STAGE2_POLICY", default="policy1").strip().lower()
STAGE2_POLICY = _raw_stage2_policy if _raw_stage2_policy in {"policy1", "policy2"} else "policy1"
GEOIP_PATH = config("GEOIP_PATH", default="").strip()
ASSET_RISK_CRITICALITY_WEIGHTS = {
    "LOW": 0.5,
    "MEDIUM": 1.0,
    "HIGH": 1.5,
    "CRITICAL": 2.0,
}
ASSET_RISK_SEVERITY_WEIGHTS = {
    "INFO": 0.5,
    "LOW": 1.0,
    "MEDIUM": 2.0,
    "HIGH": 4.0,
    "CRITICAL": 8.0,
}
ASSET_RISK_DECAY_HALF_LIFE_DAYS = float(config("ASSET_RISK_DECAY_HALF_LIFE_DAYS", default="7.0"))
MERKLE_ANCHOR = config("MERKLE_ANCHOR", default="none").strip().lower()
MERKLE_MIN_BATCH_EVENTS = max(1, config("MERKLE_MIN_BATCH_EVENTS", default=10, cast=int))
MERKLE_MAX_AGE_MINUTES = max(1, config("MERKLE_MAX_AGE_MINUTES", default=60, cast=int))
CRON_SECRET = config("CRON_SECRET", default="").strip()

