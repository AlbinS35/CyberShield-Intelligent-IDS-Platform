"""Tenant-scoped enforcement visibility and allowlist management views for ORG_MANAGER & SYS_ADMIN."""

from __future__ import annotations

import ipaddress
import json
import logging
from datetime import timedelta

from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from authentication.models import User
from authentication.permissions import TenantScopedPermission
from .models import BlockCommand, EnforcementAgent, IPAllowlist

audit_logger = logging.getLogger("cybershield.audit")


def _log_allowlist_audit(*, user, action: str, ip_or_cidr: str, reason: str = "") -> None:
    audit_logger.info(
        json.dumps(
            {
                "event": "ALLOWLIST_CHANGE",
                "action": action,
                "user": getattr(user, "email", str(user)),
                "user_id": str(user.id),
                "tenant_id": str(user.tenant_id),
                "time": timezone.now().isoformat(),
                "range": ip_or_cidr,
                "reason": reason,
            }
        )
    )


class IsOrgManagerOrSysAdmin(TenantScopedPermission):
    """Allow only ORG_MANAGER or SYS_ADMIN users within their own tenant."""

    def has_permission(self, request, view):
        return super().has_permission(request, view) and request.user.role in (
            User.Role.ORG_MANAGER,
            User.Role.SYS_ADMIN,
        )


def _normalize_ip_or_cidr(raw_value: str) -> tuple[str, ipaddress._BaseNetwork]:
    text = str(raw_value or "").strip()
    if not text:
        raise ValueError("IP or CIDR is required.")
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        return str(net), net
    ip_obj = ipaddress.ip_address(text)
    net = ipaddress.ip_network(f"{ip_obj}/{ip_obj.max_prefixlen}", strict=False)
    return str(ip_obj), net


def _serialize_allowlist(entry: IPAllowlist) -> dict:
    return {
        "id": str(entry.id),
        "ip_or_cidr": entry.ip_or_cidr,
        "reason": entry.reason,
        "is_active": entry.is_active,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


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


class EnforcementAgentListView(APIView):
    """GET /api/detection/enforcement/agents/ — list tenant agents (never exposes key hashes)."""

    permission_classes = [permissions.IsAuthenticated, IsOrgManagerOrSysAdmin]

    def get(self, request):
        agents = EnforcementAgent.objects.filter(tenant=request.user.tenant).order_by("-last_seen", "name")
        return Response(
            [
                {
                    "id": str(a.id),
                    "name": a.name,
                    "is_active": a.is_active,
                    "last_seen": a.last_seen.isoformat() if a.last_seen else None,
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                }
                for a in agents
            ]
        )


class BlockCommandListView(APIView):
    """GET /api/detection/enforcement/commands/ — list recent tenant BlockCommands."""

    permission_classes = [permissions.IsAuthenticated, IsOrgManagerOrSysAdmin]

    def get(self, request):
        commands = (
            BlockCommand.objects.filter(tenant=request.user.tenant)
            .select_related("agent")
            .order_by("-created_at")[:100]
        )
        return Response(
            [
                {
                    "id": str(cmd.id),
                    "ip": cmd.ip,
                    "reason": cmd.reason,
                    "status": cmd.status,
                    "agent_name": cmd.agent.name if cmd.agent else None,
                    "expires_at": cmd.expires_at.isoformat() if cmd.expires_at else None,
                    "created_at": cmd.created_at.isoformat() if cmd.created_at else None,
                    "applied_at": cmd.applied_at.isoformat() if cmd.applied_at else None,
                    "result_message": cmd.result_message,
                }
                for cmd in commands
            ]
        )


class IPAllowlistManageView(APIView):
    """GET/POST /api/detection/enforcement/allowlist/ — tenant-scoped IP allowlist."""

    permission_classes = [permissions.IsAuthenticated, IsOrgManagerOrSysAdmin]

    def get(self, request):
        entries = IPAllowlist.objects.filter(tenant=request.user.tenant).order_by("-created_at")
        return Response([_serialize_allowlist(e) for e in entries])

    def post(self, request):
        raw_ip = request.data.get("ip_or_cidr", "")
        reason = str(request.data.get("reason", "") or "").strip()[:500]
        try:
            normalized, net = _normalize_ip_or_cidr(raw_ip)
        except ValueError:
            return Response(
                {"detail": "Invalid IP address or CIDR block."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if net.prefixlen == 0:
            return Response(
                {"detail": "Default-route CIDR (0.0.0.0/0 or ::/0) is never permitted."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        min_prefix = 16 if net.version == 4 else 48
        if net.prefixlen < min_prefix and request.user.role != User.Role.SYS_ADMIN:
            return Response(
                {"detail": f"IPv{net.version} prefixes shorter than /{min_prefix} require SYS_ADMIN."},
                status=status.HTTP_403_FORBIDDEN,
            )

        if IPAllowlist.objects.filter(tenant=request.user.tenant, ip_or_cidr=normalized).exists():
            return Response(
                {"detail": f"'{normalized}' is already in the allowlist."},
                status=status.HTTP_409_CONFLICT,
            )

        entry = IPAllowlist.objects.create(
            tenant=request.user.tenant,
            ip_or_cidr=normalized,
            reason=reason,
            is_active=True,
            created_by=request.user,
        )
        _log_allowlist_audit(
            user=request.user,
            action="ALLOWLIST_ADD",
            ip_or_cidr=entry.ip_or_cidr,
            reason=entry.reason,
        )
        return Response(_serialize_allowlist(entry), status=status.HTTP_201_CREATED)


class IPAllowlistDeleteView(APIView):
    """DELETE /api/detection/enforcement/allowlist/<uuid:pk>/ — tenant-scoped deletion."""

    permission_classes = [permissions.IsAuthenticated, IsOrgManagerOrSysAdmin]

    def delete(self, request, pk):
        entry = get_object_or_404(IPAllowlist, id=pk, tenant=request.user.tenant)
        ip_or_cidr = entry.ip_or_cidr
        reason = entry.reason
        entry.delete()
        _log_allowlist_audit(
            user=request.user,
            action="ALLOWLIST_REMOVE",
            ip_or_cidr=ip_or_cidr,
            reason=reason,
        )
        return Response(status=status.HTTP_204_NO_CONTENT)
