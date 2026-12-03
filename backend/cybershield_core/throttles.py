"""
DRF throttle classes aligned with cybershield_core.ip_utils.get_client_ip().
"""

from rest_framework.throttling import (
    AnonRateThrottle,
    ScopedRateThrottle,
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
