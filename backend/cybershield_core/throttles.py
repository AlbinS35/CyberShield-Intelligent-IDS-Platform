"""
DRF throttle classes aligned with cybershield_core.ip_utils.get_client_ip().
"""

import hashlib

from rest_framework.throttling import (
    AnonRateThrottle,
    ScopedRateThrottle,
    SimpleRateThrottle,
    UserRateThrottle,
)

from .ip_utils import get_client_ip


class TrustedIPAnonRateThrottle(AnonRateThrottle):
    def get_ident(self, request):
        return get_client_ip(request)


class TrustedIPUserRateThrottle(UserRateThrottle):
    def get_ident(self, request):
        return get_client_ip(request)


class TrustedIPScopedRateThrottle(ScopedRateThrottle):
    def get_ident(self, request):
        return get_client_ip(request)


class PasswordResetIPThrottle(SimpleRateThrottle):
    """
    Per-IP throttle for password-reset OTP requests (3/hour by default).
    Uses Django's configured CACHES['default'] (shared across workers with Redis;
    falls back to per-worker LocMemCache only when REDIS_URL is unset).
    """

    scope = "password_reset_ip"

    def get_cache_key(self, request, view):
        return self.cache_format % {"scope": self.scope, "ident": get_client_ip(request)}


class PasswordResetEmailThrottle(SimpleRateThrottle):
    """
    Per-target-email throttle for password-reset OTP requests (3/hour by default).
    Keys by SHA-256 of normalized email so raw email addresses stay out of cache keys.
    Uses CACHES['default'] (shared across workers with Redis; per-worker on LocMemCache).
    """

    scope = "password_reset_email"

    def get_cache_key(self, request, view):
        email = request.data.get("email") if hasattr(request, "data") else None
        if not isinstance(email, str) or not email.strip():
            return None
        digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:32]
        return self.cache_format % {"scope": self.scope, "ident": digest}
