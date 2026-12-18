"""
Forensics Views
Case management, evidence upload with SHA-256 hashing,
timeline reconstruction, and chain-of-custody tracking.
"""

from django.shortcuts import get_object_or_404
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from rest_framework import viewsets, generics, permissions, status, parsers
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import ForensicCase, Evidence, CaseTimeline, ChainOfCustody, CaseComment
from .serializers import (
    ForensicCaseSerializer, EvidenceSerializer, EvidenceUploadSerializer,
    CaseTimelineSerializer, ChainOfCustodySerializer, CaseCommentSerializer,
)
from authentication.permissions import (
    IsInvestigator,
    IsAnalystOrAbove,
    CanEscalateAlert,
    IsAnalystOrInvestigator,
)


class AlertEscalateToCaseView(APIView):
    """
    POST /api/alerts/<id>/escalate/
    Idempotently escalate a tenant-owned Alert into a ForensicCase with an integrity-sealed bundle.
    """
    permission_classes = [permissions.IsAuthenticated, CanEscalateAlert]

    def post(self, request, pk):
        from authentication.models import User
        from detection.models import Alert
        from .services import escalate_alert

        alert = get_object_or_404(Alert, id=pk, tenant=request.user.tenant)
        assigned_to = None
        assigned_to_id = request.data.get("assigned_to") or request.data.get("assigned_to_id")
        if assigned_to_id:
            assigned_to = User.objects.filter(id=assigned_to_id, tenant=request.user.tenant).first()
            if assigned_to is None:
                return Response(
                    {"detail": "Invalid assigned_to user for this tenant."},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        existed = ForensicCase.objects.filter(alert=alert).exists()
        case = escalate_alert(alert, request.user, assigned_to=assigned_to)
        return Response(
            ForensicCaseSerializer(case).data,
            status=status.HTTP_200_OK if existed else status.HTTP_201_CREATED,
        )


class ForensicCaseViewSet(viewsets.ModelViewSet):
    """
    CRUD for forensic investigation cases.
    GET    /api/forensics/cases/
    POST   /api/forensics/cases/
    GET    /api/forensics/cases/{id}/
    PATCH  /api/forensics/cases/{id}/
    GET    /api/forensics/cases/{id}/timeline/   → chronological event list
    GET    /api/forensics/cases/{id}/evidence/   → evidence list for case
    """
    serializer_class = ForensicCaseSerializer
    permission_classes = [permissions.IsAuthenticated, IsAnalystOrAbove]

    def get_queryset(self):
        tenant = getattr(self.request.user, "tenant", None)
        if not tenant:
            return ForensicCase.objects.none()
        return (
            ForensicCase.objects.filter(tenant=tenant)
            .select_related("lead_investigator", "related_incident", "escalated_by", "assigned_to", "alert")
        )

    def perform_create(self, serializer):
        tenant = getattr(self.request.user, "tenant", None)
        if not tenant:
            from authentication.models import Tenant
            tenant = Tenant.objects.first()
        case = serializer.save(tenant=tenant, lead_investigator=self.request.user)
        self._auto_populate_timeline(case)

    def _auto_populate_timeline(self, case):
        """
        Auto-populates chronological timeline events for a case if none exist.
        Derives initial detection with SHA-256 seal, alert escalation,
        active containment actions, and case vault opening from related incident.
        """
        if CaseTimeline.objects.filter(case=case).exists():
            return

        from django.utils import timezone
        from datetime import timedelta
        from detection.models import IPBlocklist

        created_events = []
        user = getattr(self.request, "user", None) or case.lead_investigator

        if case.related_incident:
            inc = case.related_incident
            alerts = inc.alerts.all().order_by("created_at")

            if alerts.exists():
                for alert in alerts:
                    # 1. Threat Detection & Canonical SHA-256 Ingestion Seal
                    attack_type = alert.attack_type or "THREAT"
                    cat = CaseTimeline.EventCategory.DETECTION
                    if attack_type in ["R2L", "PROBE"]:
                        cat = CaseTimeline.EventCategory.INITIAL_ACCESS
                    elif attack_type == "U2R":
                        cat = CaseTimeline.EventCategory.PRIVILEGE_ESCALATION
                    elif attack_type == "DOS":
                        cat = CaseTimeline.EventCategory.IMPACT

                    net_ev = alert.network_event
                    hash_preview = f" (SHA-256 seal: {net_ev.log_hash[:16]}...)" if (net_ev and net_ev.log_hash) else ""

                    t1 = (net_ev.event_timestamp if (net_ev and net_ev.event_timestamp) else alert.created_at) or timezone.now()
                    created_events.append(CaseTimeline(
                        case=case,
                        category=cat,
                        title=f"Threat Ingested & Cryptographically Sealed: {alert.title}",
                        description=(
                            f"Suspicious {attack_type} telemetry detected with {alert.severity} severity. "
                            f"Canonical JSON payload immutable and SHA-256 hash-sealed at ingestion{hash_preview}."
                        ),
                        source_ip=alert.source_ip or (net_ev.source_ip if net_ev else None),
                        target_ip=net_ev.destination_ip if net_ev else None,
                        source_system=net_ev.event_source if (net_ev and net_ev.event_source) else "CyberShield IDS",
                        network_event=net_ev,
                        event_time=t1 - timedelta(minutes=2),
                        recorded_by=user,
                    ))

                    # 2. SOC Analyst Alert Escalation
                    created_events.append(CaseTimeline(
                        case=case,
                        category=CaseTimeline.EventCategory.DETECTION,
                        title=f"Alert Escalated: {alert.title}",
                        description=f"SOC Analyst verified telemetry signature and escalated alert into Incident '{inc.title}'.",
                        source_ip=alert.source_ip,
                        target_ip=net_ev.destination_ip if net_ev else None,
                        source_system="SOC Command Center",
                        network_event=net_ev,
                        event_time=alert.created_at or (t1 - timedelta(minutes=1)),
                        recorded_by=user,
                    ))

                    # Check for active blocks on this IP
                    if alert.source_ip:
                        block = IPBlocklist.objects.filter(tenant=case.tenant, ip_address=alert.source_ip).first()
                        if block:
                            created_events.append(CaseTimeline(
                                case=case,
                                category=CaseTimeline.EventCategory.RESPONSE,
                                title=f"Automated Firewall Containment: Blocked {alert.source_ip}",
                                description=f"Containment playbook triggered: inbound/outbound packets to {alert.source_ip} dropped.",
                                source_ip=alert.source_ip,
                                target_ip=net_ev.destination_ip if net_ev else None,
                                source_system="CyberShield IPS",
                                event_time=block.blocked_at if block.blocked_at else (alert.created_at + timedelta(seconds=12)),
                                recorded_by=user,
                            ))

            # 3. Incident Referral / Case Vault Opened
            first_ip = None
            if alerts.exists():
                first_ip = alerts.first().source_ip
            elif case.affected_systems and len(case.affected_systems) > 0:
                first_ip = str(case.affected_systems[0])

            created_events.append(CaseTimeline(
                case=case,
                category=CaseTimeline.EventCategory.RESPONSE,
                title=f"Case Vault Opened: {case.title}",
                description=(
                    f"Incident referred to Digital Forensics Vault. Case #{case.case_number} "
                    f"assigned for forensic chain-of-custody tracking under legal hold."
                ),
                source_ip=first_ip,
                source_system="Forensic Vault",
                event_time=case.created_at or timezone.now(),
                recorded_by=user,
            ))
        else:
            # Case opened without linked incident
            first_ip = str(case.affected_systems[0]) if (case.affected_systems and len(case.affected_systems) > 0) else None
            created_events.append(CaseTimeline(
                case=case,
                category=CaseTimeline.EventCategory.DETECTION,
                title=f"Forensic Investigation Initiated: {case.title}",
                description=case.description or f"Forensic investigation initiated under case #{case.case_number}.",
                source_ip=first_ip,
                source_system="Forensic Vault",
                event_time=case.created_at or timezone.now(),
                recorded_by=user,
            ))

        if created_events:
            CaseTimeline.objects.bulk_create(created_events)

    @action(detail=True, methods=["get"], url_path="timeline")
    def timeline(self, request, pk=None):
        """GET /api/forensics/cases/{id}/timeline/ → chronological attack timeline."""
        case = self.get_object()
        events = CaseTimeline.objects.filter(case=case).order_by("event_time")
        if not events.exists():
            self._auto_populate_timeline(case)
            events = CaseTimeline.objects.filter(case=case).order_by("event_time")
        serializer = CaseTimelineSerializer(events, many=True)
        return Response(serializer.data)

    @action(detail=True, methods=["get"], url_path="evidence")
    def evidence_list(self, request, pk=None):
        """GET /api/forensics/cases/{id}/evidence/ → all evidence for this case."""
        case = self.get_object()
        evidence = Evidence.objects.filter(case=case)
        serializer = EvidenceSerializer(evidence, many=True)
        return Response(serializer.data)

    @action(
        detail=True,
        methods=["get", "post"],
        url_path="comments",
        permission_classes=[permissions.IsAuthenticated, IsAnalystOrInvestigator],
    )
    def comments(self, request, pk=None):
        """GET/POST /api/forensics/cases/{id}/comments/ (ANALYST & INVESTIGATOR of same tenant only)."""
        case = self.get_object()
        if request.method == "GET":
            qs = case.comments.select_related("author").order_by("created_at")
            return Response(CaseCommentSerializer(qs, many=True).data)

        serializer = CaseCommentSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        comment = serializer.save(case=case, author=request.user)
        payload = CaseCommentSerializer(comment).data
        from .services import notify_tenant_ws
        notify_tenant_ws(
            case.tenant_id,
            "case.comment",
            {"comment": payload, "case_id": str(case.id)},
        )
        return Response(payload, status=status.HTTP_201_CREATED)


class EvidenceViewSet(viewsets.ModelViewSet):
    """
    POST  /api/forensics/evidence/              → upload evidence file
    GET   /api/forensics/evidence/{id}/verify/  → SHA-256 integrity check
    GET   /api/forensics/evidence/{id}/custody/ → chain-of-custody trail
    """
    permission_classes = [permissions.IsAuthenticated, IsAnalystOrAbove]
    parser_classes = [parsers.MultiPartParser, parsers.FormParser]

    def get_serializer_class(self):
        if self.action == "create":
            return EvidenceUploadSerializer
        return EvidenceSerializer

    def get_queryset(self):
        return Evidence.objects.filter(case__tenant=self.request.user.tenant)

    def perform_create(self, serializer):
        """Compute SHA-256 hash on file upload before saving."""
        from ingestion.utils import generate_file_hash
        file_obj = self.request.FILES.get("file")
        sha256_hash = generate_file_hash(file_obj) if file_obj else ""
        evidence = serializer.save(
            uploaded_by=self.request.user,
            sha256_hash=sha256_hash,
            file_name=file_obj.name if file_obj else "",
            file_size_bytes=file_obj.size if file_obj else 0,
        )
        # Auto-record in chain of custody
        ChainOfCustody.objects.create(
            evidence=evidence,
            action=ChainOfCustody.Action.COLLECTED,
            performed_by=self.request.user,
            notes="Initial evidence upload via CyberShield platform.",
        )

    @action(detail=True, methods=["get"], url_path="verify")
    def verify_hash(self, request, pk=None):
        """GET /api/forensics/evidence/{id}/verify/ → recompute and compare SHA-256."""
        evidence = self.get_object()
        from ingestion.utils import generate_file_hash
        try:
            with evidence.file.open("rb") as f:
                computed_hash = generate_file_hash(f)
            is_valid = computed_hash == evidence.sha256_hash
            # Log hash verification in chain of custody
            ChainOfCustody.objects.create(
                evidence=evidence,
                action=ChainOfCustody.Action.HASHED,
                performed_by=request.user,
                notes=f"Hash verification: {'PASSED' if is_valid else 'FAILED'}",
            )
            return Response({
                "evidence_id": str(evidence.id),
                "file_name": evidence.file_name,
                "stored_hash": evidence.sha256_hash,
                "computed_hash": computed_hash,
                "integrity_valid": is_valid,
                "verified_by": request.user.get_full_name(),
            })
        except Exception as exc:
            return Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    @action(detail=True, methods=["get"], url_path="custody")
    def custody_trail(self, request, pk=None):
        """GET /api/forensics/evidence/{id}/custody/ → chain-of-custody log."""
        evidence = self.get_object()
        custody = ChainOfCustody.objects.filter(evidence=evidence)
        serializer = ChainOfCustodySerializer(custody, many=True)
        return Response(serializer.data)


class CaseTimelineViewSet(viewsets.ModelViewSet):
    """Add/remove chronological events to a forensic case timeline."""
    serializer_class = CaseTimelineSerializer
    permission_classes = [permissions.IsAuthenticated, IsAnalystOrAbove]

    def get_queryset(self):
        return CaseTimeline.objects.filter(case__tenant=self.request.user.tenant)

    def perform_create(self, serializer):
        from django.utils import timezone
        event_time = self.request.data.get("event_time") or timezone.now()
        serializer.save(recorded_by=self.request.user, event_time=event_time)


class EventMerkleProofView(APIView):
    """GET /api/forensics/events/<event_id>/merkle-proof/ — tenant-isolated inclusion proof."""

    permission_classes = [permissions.IsAuthenticated, IsAnalystOrAbove]

    def get(self, request, event_id):
        from ingestion.models import NetworkEvent
        from .merkle import build_tree
        from .models import MerkleBatch

        event = get_object_or_404(NetworkEvent, id=event_id, tenant=request.user.tenant)
        if event.chain_seq is None or not event.log_hash:
            return Response(
                {"detail": "Event is not sealed in the per-tenant hash chain yet."},
                status=status.HTTP_404_NOT_FOUND,
            )

        batch = (
            MerkleBatch.objects.filter(
                tenant=request.user.tenant,
                first_chain_seq__lte=event.chain_seq,
                last_chain_seq__gte=event.chain_seq,
            )
            .order_by("-batch_seq")
            .first()
        )
        if batch is None:
            return Response(
                {"detail": "Event has not been batched into a Merkle root yet."},
                status=status.HTTP_404_NOT_FOUND,
            )

        batch_events = list(
            NetworkEvent.objects.filter(
                tenant=request.user.tenant,
                chain_seq__isnull=False,
                chain_seq__gte=batch.first_chain_seq,
                chain_seq__lte=batch.last_chain_seq,
            )
            .exclude(log_hash="")
            .order_by("chain_seq")
            .values("id", "chain_seq", "log_hash")
        )
        idx = next((i for i, row in enumerate(batch_events) if str(row["id"]) == str(event.id)), None)
        if idx is None:
            return Response({"detail": "Event leaf missing from batch range."}, status=status.HTTP_404_NOT_FOUND)

        tree = build_tree([row["log_hash"] for row in batch_events])
        proof = tree.get_proof(idx)
        return Response({
            "event_id": str(event.id),
            "chain_seq": event.chain_seq,
            "leaf": event.log_hash,
            "leaf_index": idx,
            "proof": proof,
            "root": batch.root_hex,
            "batch": {
                "id": str(batch.id),
                "batch_seq": batch.batch_seq,
                "leaf_count": batch.leaf_count,
                "first_chain_seq": batch.first_chain_seq,
                "last_chain_seq": batch.last_chain_seq,
                "created_at": batch.created_at.isoformat() if batch.created_at else None,
            },
            "anchor_type": batch.anchor_type,
            "anchor_status": batch.anchor_status,
            "anchor_proof": batch.anchor_proof,
        })


class VerifyMerkleProofView(APIView):
    """GET /api/forensics/verify-proof/ — verify a submitted Merkle inclusion proof."""

    permission_classes = [permissions.IsAuthenticated, IsAnalystOrAbove]

    def get(self, request):
        import json
        from .merkle import verify_proof
        from .models import MerkleBatch

        leaf = request.query_params.get("leaf") or (request.data.get("leaf") if isinstance(request.data, dict) else None)
        root = request.query_params.get("root") or (request.data.get("root") if isinstance(request.data, dict) else None)
        raw_proof = request.query_params.get("proof")
        if raw_proof is None and isinstance(request.data, dict):
            raw_proof = request.data.get("proof")

        batch_id = request.query_params.get("batch_id")
        if batch_id:
            batch = get_object_or_404(MerkleBatch, id=batch_id, tenant=request.user.tenant)
            root = root or batch.root_hex

        if leaf is None or root is None or raw_proof is None:
            return Response(
                {"detail": "Query parameters 'leaf', 'proof', and 'root' are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if isinstance(raw_proof, str):
            try:
                proof = json.loads(raw_proof)
            except json.JSONDecodeError:
                return Response({"detail": "'proof' must be valid JSON."}, status=status.HTTP_400_BAD_REQUEST)
        else:
            proof = raw_proof

        if not isinstance(proof, list):
            return Response({"detail": "'proof' must be a JSON list."}, status=status.HTTP_400_BAD_REQUEST)

        verified = verify_proof(leaf, proof, str(root))
        tenant_batch_found = MerkleBatch.objects.filter(
            tenant=request.user.tenant, root_hex=str(root)
        ).exists()
        return Response({
            "verified": verified,
            "leaf": leaf,
            "root": root,
            "tenant_batch_found": tenant_batch_found,
        })


_SEAL_DUE_THROTTLE_KEY = "cybershield:merkle:seal_due:throttle"
_SEAL_DUE_THROTTLE_SECONDS = 60


@method_decorator(csrf_exempt, name="dispatch")
class SealDueMerkleBatchesView(APIView):
    """
    POST /api/forensics/merkle/seal-due/
    External-cron trigger for seal_due_batches() guarded by CRON_SECRET + X-Cron-Secret.
    Disabled (404) when CRON_SECRET is unset/empty; throttled to max 1 successful run / 60s.
    """

    authentication_classes = []
    permission_classes = [permissions.AllowAny]
    throttle_classes = []

    def post(self, request):
        import hmac
        import logging
        import os
        from django.conf import settings as django_settings
        from django.core.cache import cache
        from .services import seal_due_batches

        expected_secret = (
            os.environ["CRON_SECRET"].strip()
            if "CRON_SECRET" in os.environ
            else str(getattr(django_settings, "CRON_SECRET", "") or "").strip()
        )
        if not expected_secret:
            return Response({"detail": "Not found."}, status=status.HTTP_404_NOT_FOUND)

        provided_secret = (
            request.headers.get("X-Cron-Secret")
            or request.META.get("HTTP_X_CRON_SECRET")
            or ""
        )
        if not provided_secret or not hmac.compare_digest(
            str(provided_secret).encode("utf-8"),
            expected_secret.encode("utf-8"),
        ):
            return Response({"detail": "Forbidden."}, status=status.HTTP_403_FORBIDDEN)

        # Atomic lock before running so concurrent cron triggers cannot both enter
        added_lock = False
        try:
            acquired = cache.add(
                _SEAL_DUE_THROTTLE_KEY,
                "1",
                timeout=_SEAL_DUE_THROTTLE_SECONDS,
            )
            if not acquired:
                return Response(
                    {"detail": "Rate limit exceeded."},
                    status=status.HTTP_429_TOO_MANY_REQUESTS,
                )
            added_lock = True
        except Exception:
            pass

        try:
            counts = seal_due_batches()
        except Exception:
            if added_lock:
                try:
                    cache.delete(_SEAL_DUE_THROTTLE_KEY)
                except Exception:
                    pass
            raise

        logging.getLogger("cybershield.forensics.cron").info(
            "merkle.seal_due: tenants_checked=%d batches_sealed=%d batches_upgraded=%d errors=%d",
            counts["tenants_checked"],
            counts["batches_sealed"],
            counts["batches_upgraded"],
            counts["errors"],
        )
        return Response(counts, status=status.HTTP_200_OK)
