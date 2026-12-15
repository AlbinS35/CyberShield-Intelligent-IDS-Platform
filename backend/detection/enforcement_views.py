"""Tenant-scoped enforcement visibility and allowlist management views for ORG_MANAGER & SYS_ADMIN."""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone
from rest_framework import permissions
from rest_framework.response import Response
from rest_framework.views import APIView

from authentication.models import User
from authentication.permissions import TenantScopedPermission
from .models import EnforcementAgent


class IsOrgManagerOrSysAdmin(TenantScopedPermission):
    """Allow only ORG_MANAGER or SYS_ADMIN users within their own tenant."""

    def has_permission(self, request, view):
        return super().has_permission(request, view) and request.user.role in (
            User.Role.ORG_MANAGER,
            User.Role.SYS_ADMIN,
        )


class ContainmentModeView(APIView):
    """
    GET /api/detection/enforcement/mode/
    Read-only tenant-scoped containment mode check (no agent keys/secrets).
    """

    permission_classes = [permissions.IsAuthenticated, IsOrgManagerOrSysAdmin]

    def get(self, request):
        cutoff = timezone.now() - timedelta(minutes=5)
        latest_active = (
            EnforcementAgent.objects.filter(
                tenant=request.user.tenant,
                is_active=True,
                last_seen__isnull=False,
            )
            .order_by("-last_seen")
            .first()
        )
        connected = bool(latest_active and latest_active.last_seen and latest_active.last_seen >= cutoff)
        return Response(
            {
                "mode": "agent" if connected else "simulated",
                "agent_connected": connected,
                "agent_name": latest_active.name if latest_active else None,
                "last_seen": latest_active.last_seen.isoformat()
                if (latest_active and latest_active.last_seen)
                else None,
            }
        )
