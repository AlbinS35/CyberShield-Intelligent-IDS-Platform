"""
Pull-model API for On-Prem Enforcement Agents.

Authentication: X-Agent-Key header verified against SHA-256 api_key_hash.
All endpoints are strictly tenant-scoped, throttled, and idempotent.
"""

from __future__ import annotations

from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework import permissions, status
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.response import Response
from rest_framework.views import APIView

from cybershield_core.throttles import TrustedIPScopedRateThrottle
from .models import BlockCommand, EnforcementAgent, IPBlocklist, PlaybookExecution

VALID_REPORTABLE_STATUSES = {
    BlockCommand.Status.APPLIED,
    BlockCommand.Status.FAILED,
    BlockCommand.Status.EXPIRED,
    BlockCommand.Status.REJECTED,
}
TERMINAL_STATUSES = {
    BlockCommand.Status.FAILED,
    BlockCommand.Status.EXPIRED,
    BlockCommand.Status.REJECTED,
}


class AgentKeyAuthentication(BaseAuthentication):
    """Authenticate an EnforcementAgent using the X-Agent-Key header."""

    header_name = "HTTP_X_AGENT_KEY"

    def authenticate_header(self, request):
        return "X-Agent-Key"

    def authenticate(self, request):
        raw_key = request.headers.get("X-Agent-Key") or request.META.get(self.header_name)
        if not raw_key:
            return None
        key_hash = EnforcementAgent.hash_key(str(raw_key).strip())
        agent = (
            EnforcementAgent.objects.select_related("tenant")
            .filter(api_key_hash=key_hash)
            .first()
        )
        if agent is None or not agent.is_active:
            raise AuthenticationFailed("Invalid or disabled enforcement agent key.")
        return (agent, None)


class IsEnforcementAgent(permissions.BasePermission):
    """Allow access strictly to an active authenticated EnforcementAgent (never JWT users)."""

    def has_permission(self, request, view):
        return bool(
            request.user
            and isinstance(request.user, EnforcementAgent)
            and request.user.is_active
        )


class AgentPollThrottle(TrustedIPScopedRateThrottle):
    scope = "agent_poll"


class _BaseAgentView(APIView):
    authentication_classes = [AgentKeyAuthentication]
    permission_classes = [IsEnforcementAgent]
    throttle_classes = [AgentPollThrottle]
    throttle_scope = "agent_poll"

    @staticmethod
    def _touch_agent(agent: EnforcementAgent, now):
        agent.last_seen = now
        agent.save(update_fields=["last_seen"])


class AgentPendingCommandsView(_BaseAgentView):
    """GET /api/agent/commands/pending/ -> pending QUEUED commands for the agent's tenant."""

    def get(self, request):
        agent: EnforcementAgent = request.user
        now = timezone.now()
        self._touch_agent(agent, now)

        BlockCommand.objects.filter(
            tenant=agent.tenant,
            status=BlockCommand.Status.QUEUED,
            expires_at__lte=now,
        ).update(
            status=BlockCommand.Status.EXPIRED,
            result_message="Expired before agent pickup",
        )

        pending = (
            BlockCommand.objects.filter(
                tenant=agent.tenant,
                status=BlockCommand.Status.QUEUED,
                expires_at__gt=now,
            )
            .filter(Q(agent=agent) | Q(agent__isnull=True))
            .order_by("created_at")[:50]
        )

        return Response(
            {
                "agent_id": str(agent.id),
                "agent_name": agent.name,
                "tenant_id": str(agent.tenant_id),
                "server_time": now.isoformat(),
                "commands": [
                    {
                        "id": str(c.id),
                        "ip": str(c.ip),
                        "reason": c.reason,
                        "expires_at": c.expires_at.isoformat(),
                        "created_at": c.created_at.isoformat(),
                    }
                    for c in pending
                ],
            },
            status=status.HTTP_200_OK,
        )


class AgentCommandResultView(_BaseAgentView):
    """POST /api/agent/commands/<id>/result/ -> idempotent status update logged to containment."""

    def post(self, request, command_id):
        agent: EnforcementAgent = request.user
        now = timezone.now()
        self._touch_agent(agent, now)

        new_status = str(request.data.get("status", "")).strip().upper()
        if new_status not in VALID_REPORTABLE_STATUSES:
            return Response(
                {
                    "detail": (
                        f"Invalid status '{new_status}'. Expected one of: "
                        f"{sorted(VALID_REPORTABLE_STATUSES)}"
                    )
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        result_message = str(request.data.get("result_message", "") or "")[:1000]

        with transaction.atomic():
            cmd = (
                BlockCommand.objects.select_for_update()
                .filter(id=command_id, tenant=agent.tenant)
                .first()
            )
            if cmd is None:
                return Response(
                    {"detail": "BlockCommand not found for this tenant."},
                    status=status.HTTP_404_NOT_FOUND,
                )

            # Idempotent handling & immutable terminal state guard
            if cmd.status == new_status or cmd.status in TERMINAL_STATUSES:
                return Response(
                    {
                        "id": str(cmd.id),
                        "ip": str(cmd.ip),
                        "status": cmd.status,
                        "idempotent": True,
                    },
                    status=status.HTTP_200_OK,
                )

            if cmd.status == BlockCommand.Status.APPLIED and new_status != BlockCommand.Status.EXPIRED:
                return Response(
                    {
                        "id": str(cmd.id),
                        "ip": str(cmd.ip),
                        "status": cmd.status,
                        "idempotent": True,
                    },
                    status=status.HTTP_200_OK,
                )

            cmd.status = new_status
            if cmd.agent_id is None:
                cmd.agent = agent
            cmd.result_message = result_message
            if new_status == BlockCommand.Status.APPLIED and cmd.applied_at is None:
                cmd.applied_at = now
            cmd.save()

            # Sync existing containment audit log (PlaybookExecution + IPBlocklist)
            ex = cmd.playbook_execution
            log_line = f"[On-Prem Agent '{agent.name}'] {new_status}: {result_message or 'no details'}"
            if ex is not None:
                if new_status == BlockCommand.Status.APPLIED:
                    ex.status = PlaybookExecution.ExecStatus.SUCCESS
                    ex.stdout = f"{ex.stdout}\n{log_line}".strip()
                    ex.exit_code = 0
                elif new_status == BlockCommand.Status.FAILED:
                    ex.status = PlaybookExecution.ExecStatus.FAILED
                    ex.stderr = f"{ex.stderr}\n{log_line}".strip()
                    ex.exit_code = 1
                elif new_status == BlockCommand.Status.REJECTED:
                    ex.status = PlaybookExecution.ExecStatus.REJECTED
                    ex.stderr = f"{ex.stderr}\n{log_line}".strip()
                    ex.exit_code = 1
                elif new_status == BlockCommand.Status.EXPIRED:
                    ex.stdout = f"{ex.stdout}\n{log_line}".strip()
                    if ex.status == PlaybookExecution.ExecStatus.PENDING:
                        ex.status = PlaybookExecution.ExecStatus.SUCCESS
                ex.completed_at = ex.completed_at or now
                ex.save()

            if new_status == BlockCommand.Status.APPLIED:
                IPBlocklist.objects.update_or_create(
                    tenant=agent.tenant,
                    ip_address=cmd.ip,
                    defaults={
                        "reason": cmd.reason or f"Blocked by on-prem agent {agent.name}",
                        "playbook_execution": ex,
                        "is_active": True,
                        "expires_at": cmd.expires_at,
                    },
                )
            elif new_status in {
                BlockCommand.Status.FAILED,
                BlockCommand.Status.REJECTED,
                BlockCommand.Status.EXPIRED,
            }:
                IPBlocklist.objects.filter(
                    tenant=agent.tenant,
                    ip_address=cmd.ip,
                    is_active=True,
                ).update(is_active=False)

        return Response(
            {
                "id": str(cmd.id),
                "ip": str(cmd.ip),
                "status": cmd.status,
                "applied_at": cmd.applied_at.isoformat() if cmd.applied_at else None,
                "idempotent": False,
            },
            status=status.HTTP_200_OK,
        )
