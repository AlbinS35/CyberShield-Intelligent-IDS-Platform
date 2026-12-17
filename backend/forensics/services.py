"""Forensic case escalation, evidence bundle assembly, canonical SHA-256 sealing, and WS alerts."""

import asyncio
import hashlib
import json
import logging
import os
from datetime import timedelta
from typing import Any, Dict, List, Optional

from django.db import models, transaction
from django.utils import timezone

from .anchoring import get_anchorer
from .models import CaseTimeline, ForensicCase, MerkleBatch
from .merkle import build_tree

logger = logging.getLogger("cybershield.forensics.services")
_WS_NOTIFY_TIMEOUT_SECONDS = 1.5


def canonical_bundle_json(bundle: Dict[str, Any]) -> str:
    """Serialize an evidence bundle deterministically for hashing."""
    return json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_bundle_sha256(bundle: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of an evidence bundle."""
    return hashlib.sha256(canonical_bundle_json(bundle).encode("utf-8")).hexdigest()


def notify_tenant_ws(tenant_id: Any, event_type: str, payload: Dict[str, Any]) -> None:
    """Send a bounded-timeout Channels notification to alerts_<tenant_id>; never raises."""
    if not tenant_id:
        return
    try:
        from asgiref.sync import async_to_sync
        from channels.layers import get_channel_layer

        channel_layer = get_channel_layer()
        if channel_layer is None:
            return
        group_name = f"alerts_{tenant_id}"
        message = {"type": event_type, **payload}

        async def _send():
            await asyncio.wait_for(
                channel_layer.group_send(group_name, message),
                timeout=_WS_NOTIFY_TIMEOUT_SECONDS,
            )

        async_to_sync(_send)()
    except Exception as exc:
        logger.warning(f"[WS] Notification '{event_type}' skipped for tenant {tenant_id}: {exc}")


def _iso(dt) -> Optional[str]:
    return dt.isoformat() if dt else None


def build_evidence_bundle(
    alert,
    window_hours: int = 24,
    max_timeline_items: int = 100,
    snapshot_at=None,
) -> Dict[str, Any]:
    """
    Assemble the forensic evidence bundle for an Alert without mock fallbacks:
      - alert snapshot
      - suricata_eve_json (raw NetworkEvent.raw_data if present)
      - shap_attributions (real ensure_shap_explanation output or [])
      - containment_logs (IPBlocklist + PlaybookExecution for source_ip)
      - source_ip_enrichment snapshot with timestamp (covered by bundle hash)
      - timeline (chronological related Alerts & NetworkEvents in bounded +/- window)
    """
    from detection.enrichment import enrich_ip
    from detection.models import Alert, IPBlocklist, MLInferenceLog, PlaybookExecution
    from detection.tasks import ensure_shap_explanation
    from ingestion.models import NetworkEvent

    net_ev = alert.network_event
    suricata_eve_json = net_ev.raw_data if net_ev is not None else None

    shap_attributions: List[Dict[str, Any]] = []
    shap_status = "unavailable"
    log_entry = None
    if net_ev is not None:
        log_entry = MLInferenceLog.objects.filter(network_event=net_ev).order_by("-inferred_at").first()
        if log_entry is not None:
            shap_attributions = ensure_shap_explanation(log_entry, top_n=8) or []
            if shap_attributions:
                shap_status = "available"

    src_ip = alert.source_ip or (net_ev.source_ip if net_ev is not None else None)

    ip_blocks_data: List[Dict[str, Any]] = []
    execs_data: List[Dict[str, Any]] = []
    if src_ip:
        blocks = (
            IPBlocklist.objects.filter(ip_address=src_ip)
            .filter(models.Q(tenant=alert.tenant) | models.Q(is_global=True))
            .order_by("blocked_at", "id")
        )
        ip_blocks_data = [
            {
                "id": str(b.id),
                "ip_address": b.ip_address,
                "reason": b.reason,
                "blocked_at": _iso(b.blocked_at),
                "expires_at": _iso(b.expires_at),
                "is_active": b.is_active,
                "is_global": b.is_global,
            }
            for b in blocks
        ]

    exec_qs = (
        PlaybookExecution.objects.select_related("playbook")
        .filter(playbook__tenant=alert.tenant)
        .filter(models.Q(alert=alert) | (models.Q(target_ip=src_ip) if src_ip else models.Q(pk__in=[])))
        .order_by("executed_at", "id")
        .distinct()
    )
    execs_data = [
        {
            "id": str(ex.id),
            "playbook_name": ex.playbook.name if ex.playbook else None,
            "status": ex.status,
            "target_ip": ex.target_ip,
            "exit_code": ex.exit_code,
            "is_dry_run": ex.is_dry_run,
            "executed_at": _iso(ex.executed_at),
            "completed_at": _iso(ex.completed_at),
        }
        for ex in exec_qs
    ]

    timeline_items: List[Dict[str, Any]] = []
    if src_ip:
        anchor = (
            (net_ev.event_timestamp if net_ev is not None else None)
            or alert.created_at
            or timezone.now()
        )
        w_start = anchor - timedelta(hours=window_hours)
        w_end = anchor + timedelta(hours=window_hours)

        rel_events = (
            NetworkEvent.objects.filter(
                tenant=alert.tenant,
                source_ip=src_ip,
                event_timestamp__gte=w_start,
                event_timestamp__lte=w_end,
            )
            .order_by("event_timestamp", "id")[:max_timeline_items]
        )
        for ev in rel_events:
            timeline_items.append({
                "kind": "NETWORK_EVENT",
                "id": str(ev.id),
                "timestamp": _iso(ev.event_timestamp),
                "source_ip": ev.source_ip,
                "destination_ip": ev.destination_ip,
                "event_source": ev.event_source,
                "ml_classification": ev.ml_classification,
                "ml_confidence": ev.ml_confidence,
                "log_hash": ev.log_hash,
            })

        rel_alerts = (
            Alert.objects.filter(
                tenant=alert.tenant,
                source_ip=src_ip,
                created_at__gte=w_start,
                created_at__lte=w_end,
            )
            .order_by("created_at", "id")[:max_timeline_items]
        )
        for al in rel_alerts:
            timeline_items.append({
                "kind": "ALERT",
                "id": str(al.id),
                "timestamp": _iso(al.created_at),
                "title": al.title,
                "severity": al.severity,
                "attack_type": al.attack_type,
                "ml_confidence": al.ml_confidence,
                "status": al.status,
            })

        timeline_items.sort(key=lambda item: (item["timestamp"] or "", item["kind"], item["id"]))
        timeline_items = timeline_items[:max_timeline_items]

    source_ip_enrichment = None
    if src_ip:
        enrichment_data = enrich_ip(alert.tenant, src_ip, user_role="INVESTIGATOR", allow_rdap=True)
        snap_ts = (
            _iso(snapshot_at)
            if snapshot_at is not None
            else (
                enrichment_data.get("fetched_at")
                or (enrichment_data.get("asset") or {}).get("last_seen")
                or _iso((net_ev.event_timestamp if net_ev is not None else None) or alert.created_at)
            )
        )
        source_ip_enrichment = {
            **enrichment_data,
            "snapshot_at": snap_ts,
        }

    return {
        "schema_version": 1,
        "alert": {
            "id": str(alert.id),
            "title": alert.title,
            "severity": alert.severity,
            "attack_type": alert.attack_type,
            "ml_confidence": alert.ml_confidence,
            "playbook_gated": alert.playbook_gated,
            "suricata_signature": alert.suricata_signature,
            "suricata_severity": alert.suricata_severity,
            "source_ip": src_ip,
            "destination_ip": alert.destination_ip,
            "created_at": _iso(alert.created_at),
        },
        "suricata_eve_json": suricata_eve_json,
        "network_event": (
            {
                "id": str(net_ev.id),
                "event_source": net_ev.event_source,
                "event_timestamp": _iso(net_ev.event_timestamp),
                "log_hash": net_ev.log_hash,
                "chain_seq": net_ev.chain_seq,
                "features_incomplete": net_ev.features_incomplete,
            }
            if net_ev is not None
            else None
        ),
        "shap_status": shap_status,
        "shap_attributions": shap_attributions,
        "containment_logs": {
            "ip_blocks": ip_blocks_data,
            "playbook_executions": execs_data,
        },
        "source_ip_enrichment": source_ip_enrichment,
        "timeline": timeline_items,
    }


def _seed_case_timeline_from_bundle(case: ForensicCase, alert, user) -> None:
    if CaseTimeline.objects.filter(case=case).exists():
        return
    net_ev = alert.network_event
    entries = []
    t_base = (net_ev.event_timestamp if net_ev is not None else None) or alert.created_at or timezone.now()
    entries.append(
        CaseTimeline(
            case=case,
            category=CaseTimeline.EventCategory.DETECTION,
            title=f"Alert Escalated to Forensic Case: {alert.title}"[:300],
            description=alert.description or alert.title,
            source_ip=alert.source_ip,
            target_ip=alert.destination_ip,
            source_system=net_ev.event_source if net_ev is not None else "CyberShield SOC",
            network_event=net_ev,
            event_time=t_base,
            recorded_by=user,
        )
    )
    entries.append(
        CaseTimeline(
            case=case,
            category=CaseTimeline.EventCategory.RESPONSE,
            title=f"Case Vault Opened: {case.case_number}"[:300],
            description=f"Evidence bundle sealed (SHA-256: {case.bundle_sha256[:16]}...).",
            source_ip=alert.source_ip,
            target_ip=alert.destination_ip,
            source_system="Forensic Vault",
            event_time=case.created_at or timezone.now(),
            recorded_by=user,
        )
    )
    CaseTimeline.objects.bulk_create(entries)


def escalate_alert(alert, user, assigned_to=None) -> ForensicCase:
    """
    Idempotently escalate an Alert into a ForensicCase with an integrity-sealed evidence bundle.
    A repeated call for the same alert returns the existing ForensicCase without duplicating it.
    """
    from detection.models import Alert

    with transaction.atomic():
        locked_alert = Alert.objects.select_for_update().get(pk=alert.pk)
        existing = (
            ForensicCase.objects.select_related("escalated_by", "assigned_to", "alert")
            .filter(alert=locked_alert)
            .first()
        )
        if existing is not None:
            return existing

        bundle = build_evidence_bundle(locked_alert, snapshot_at=timezone.now())
        bundle_sha = compute_bundle_sha256(bundle)
        src_ip = locked_alert.source_ip or (locked_alert.network_event.source_ip if locked_alert.network_event else None)
        systems = [ip for ip in (src_ip, locked_alert.destination_ip) if ip]

        case = ForensicCase.objects.create(
            tenant=locked_alert.tenant,
            alert=locked_alert,
            title=f"Forensic Case: {locked_alert.title}"[:300],
            description=locked_alert.description or f"Escalated from alert {locked_alert.id}",
            status=ForensicCase.Status.OPEN,
            escalated_by=user,
            assigned_to=assigned_to,
            lead_investigator=assigned_to,
            attack_vector=locked_alert.attack_type or "",
            affected_systems=systems,
            evidence_bundle=bundle,
            bundle_sha256=bundle_sha,
        )
        locked_alert.status = Alert.Status.ESCALATED
        locked_alert.save(update_fields=["status"])
        _seed_case_timeline_from_bundle(case, locked_alert, user)

    notify_tenant_ws(
        case.tenant_id,
        "case.created",
        {
            "case": {
                "id": str(case.id),
                "case_number": case.case_number,
                "alert_id": str(case.alert_id),
                "status": case.status,
                "bundle_sha256": case.bundle_sha256,
            }
        },
    )
    return case


def seal_tenant_merkle_batch(tenant_id, anchorer=None) -> Optional[MerkleBatch]:
    """
    Create the next MerkleBatch for `tenant_id` covering all sealed, unbatched
    NetworkEvents ordered by chain_seq, then anchor the root (default MERKLE_ANCHOR=none).
    Returns None if no new sealed leaves exist.
    """
    from authentication.models import Tenant
    from ingestion.models import NetworkEvent

    active_anchorer = anchorer or get_anchorer()
    initial_status = (
        MerkleBatch.AnchorStatus.LOCAL
        if active_anchorer.anchor_type == "none"
        else MerkleBatch.AnchorStatus.PENDING
    )

    with transaction.atomic():
        tenant = Tenant.objects.select_for_update().get(pk=tenant_id)
        last_batch = (
            MerkleBatch.objects.filter(tenant=tenant)
            .order_by("-batch_seq")
            .first()
        )
        after_seq = last_batch.last_chain_seq if last_batch else 0
        next_seq = (last_batch.batch_seq + 1) if last_batch else 1

        raw_events = list(
            NetworkEvent.objects.filter(
                tenant=tenant,
                chain_seq__isnull=False,
                chain_seq__gt=after_seq,
            )
            .exclude(log_hash="")
            .order_by("chain_seq")
            .values("chain_seq", "log_hash")
        )
        # Stop at the first missing chain_seq gap so batches remain strictly contiguous
        expected_seq = after_seq + 1
        events = []
        for ev in raw_events:
            seq = int(ev["chain_seq"])
            if seq != expected_seq:
                break
            events.append(ev)
            expected_seq += 1

        if not events:
            return None

        leaves = [ev["log_hash"] for ev in events]
        tree = build_tree(leaves)
        batch = MerkleBatch.objects.create(
            tenant=tenant,
            batch_seq=next_seq,
            root_hex=tree.root,
            leaf_count=len(leaves),
            first_chain_seq=int(events[0]["chain_seq"]),
            last_chain_seq=int(events[-1]["chain_seq"]),
            anchor_type=active_anchorer.anchor_type,
            anchor_status=initial_status,
            anchor_proof="",
        )

    if active_anchorer.anchor_type != "none":
        res = active_anchorer.anchor(batch.root_hex)
        batch.anchor_type = res.anchor_type
        batch.anchor_status = res.anchor_status
        batch.anchor_proof = res.anchor_proof
        batch.save(update_fields=["anchor_type", "anchor_status", "anchor_proof"])
    return batch


def retry_pending_anchors(tenant_filter: Optional[str] = None, anchorer=None) -> int:
    """Retry any MerkleBatch with anchor_status=PENDING and empty anchor_proof."""
    active_anchorer = anchorer or get_anchorer()
    if active_anchorer.anchor_type == "none":
        return 0
    qs = MerkleBatch.objects.filter(
        anchor_type=active_anchorer.anchor_type,
        anchor_status=MerkleBatch.AnchorStatus.PENDING,
        anchor_proof="",
    ).order_by("created_at")
    if tenant_filter:
        import uuid as _uuid
        try:
            _uuid.UUID(str(tenant_filter))
            qs = qs.filter(models.Q(tenant_id=tenant_filter) | models.Q(tenant__slug=tenant_filter))
        except ValueError:
            qs = qs.filter(tenant__slug=tenant_filter)

    updated = 0
    for batch in qs:
        res = active_anchorer.anchor(batch.root_hex)
        if res.anchor_proof or res.anchor_status != batch.anchor_status:
            batch.anchor_status = res.anchor_status
            batch.anchor_proof = res.anchor_proof
            batch.save(update_fields=["anchor_status", "anchor_proof"])
            if res.anchor_proof:
                updated += 1
    return updated


def upgrade_pending_batches(tenant_filter: Optional[str] = None, anchorer=None) -> int:
    """Upgrade PENDING OTS batches that have a stored calendar proof toward CONFIRMED."""
    active_anchorer = anchorer or get_anchorer()
    if active_anchorer.anchor_type == "none":
        return 0
    qs = (
        MerkleBatch.objects.filter(
            anchor_type=active_anchorer.anchor_type,
            anchor_status=MerkleBatch.AnchorStatus.PENDING,
        )
        .exclude(anchor_proof="")
        .order_by("created_at")
    )
    if tenant_filter:
        import uuid as _uuid
        try:
            _uuid.UUID(str(tenant_filter))
            qs = qs.filter(models.Q(tenant_id=tenant_filter) | models.Q(tenant__slug=tenant_filter))
        except ValueError:
            qs = qs.filter(tenant__slug=tenant_filter)

    confirmed = 0
    for batch in qs:
        res = active_anchorer.upgrade(batch.root_hex, batch.anchor_proof)
        if res is not None and res.anchor_status == MerkleBatch.AnchorStatus.CONFIRMED:
            batch.anchor_status = res.anchor_status
            batch.anchor_proof = res.anchor_proof
            batch.save(update_fields=["anchor_status", "anchor_proof"])
            confirmed += 1
    return confirmed


def seal_all_tenants_merkle_batches(tenant_filter: Optional[str] = None) -> List[MerkleBatch]:
    """Seal new Merkle batches across all tenants (or one filtered by ID/slug)."""
    from authentication.models import Tenant

    qs = Tenant.objects.all().order_by("id")
    if tenant_filter:
        import uuid as _uuid
        try:
            _uuid.UUID(str(tenant_filter))
            qs = qs.filter(models.Q(id=tenant_filter) | models.Q(slug=tenant_filter))
        except ValueError:
            qs = qs.filter(slug=tenant_filter)

    created: List[MerkleBatch] = []
    for t in qs:
        batch = seal_tenant_merkle_batch(t.id)
        if batch is not None:
            created.append(batch)
    return created


def _int_setting_or_env(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        try:
            from django.conf import settings as django_settings
            if django_settings.configured:
                val = getattr(django_settings, name, None)
                if val is not None and str(val).strip() != "":
                    raw = str(val).strip()
        except Exception:
            raw = ""
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def seal_due_batches(
    min_events: Optional[int] = None,
    max_age_minutes: Optional[int] = None,
    tenant_filter: Optional[str] = None,
    anchorer=None,
) -> Dict[str, int]:
    """
    For each tenant with sealed unbatched NetworkEvents, seal a MerkleBatch only when:
      - contiguous unbatched count >= MERKLE_MIN_BATCH_EVENTS (default 10), OR
      - oldest contiguous unbatched event (by ingested_at) is older than MERKLE_MAX_AGE_MINUTES (default 60).
    After sealing, runs upgrade_pending_batches() for pending OpenTimestamps anchors.
    Returns counts only (never event contents or secrets).
    """
    from datetime import timedelta
    from authentication.models import Tenant
    from ingestion.models import NetworkEvent

    threshold_count = (
        max(1, int(min_events))
        if min_events is not None
        else _int_setting_or_env("MERKLE_MIN_BATCH_EVENTS", 10, minimum=1)
    )
    threshold_minutes = (
        max(1, int(max_age_minutes))
        if max_age_minutes is not None
        else _int_setting_or_env("MERKLE_MAX_AGE_MINUTES", 60, minimum=1)
    )
    cutoff = timezone.now() - timedelta(minutes=threshold_minutes)
    active_anchorer = anchorer or get_anchorer()

    qs = Tenant.objects.all().order_by("id")
    if tenant_filter:
        import uuid as _uuid
        try:
            _uuid.UUID(str(tenant_filter))
            qs = qs.filter(models.Q(id=tenant_filter) | models.Q(slug=tenant_filter))
        except ValueError:
            qs = qs.filter(slug=tenant_filter)

    tenants_checked = 0
    batches_sealed = 0
    batches_upgraded = 0
    errors = 0

    for tenant in qs:
        tenants_checked += 1
        try:
            last_batch = (
                MerkleBatch.objects.filter(tenant=tenant)
                .order_by("-batch_seq")
                .first()
            )
            after_seq = last_batch.last_chain_seq if last_batch else 0
            pending_rows = list(
                NetworkEvent.objects.filter(
                    tenant=tenant,
                    chain_seq__isnull=False,
                    chain_seq__gt=after_seq,
                )
                .exclude(log_hash="")
                .order_by("chain_seq")
                .values("chain_seq", "ingested_at")
            )
            if not pending_rows:
                continue

            expected_seq = after_seq + 1
            contiguous_rows = []
            for row in pending_rows:
                if int(row["chain_seq"]) != expected_seq:
                    break
                contiguous_rows.append(row)
                expected_seq += 1

            if not contiguous_rows:
                continue

            oldest_ingested = min(r["ingested_at"] for r in contiguous_rows if r.get("ingested_at") is not None)
            count_due = len(contiguous_rows) >= threshold_count
            age_due = oldest_ingested <= cutoff
            if not (count_due or age_due):
                continue

            batch = seal_tenant_merkle_batch(tenant.id, anchorer=active_anchorer)
            if batch is not None:
                batches_sealed += 1
        except Exception as exc:
            errors += 1
            logger.warning(f"[Merkle] seal_due_batches error for tenant {tenant.id}: {exc}")

    try:
        batches_upgraded = upgrade_pending_batches(tenant_filter=tenant_filter, anchorer=active_anchorer)
    except Exception as exc:
        errors += 1
        logger.warning(f"[Merkle] upgrade_pending_batches error: {exc}")

    return {
        "tenants_checked": tenants_checked,
        "batches_sealed": batches_sealed,
        "batches_upgraded": batches_upgraded,
        "errors": errors,
    }
