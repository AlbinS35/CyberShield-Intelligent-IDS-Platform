"""
Redis Streams Telemetry Ingestion Pipeline (Phase 2, Week 2).

Decouples high-burst HTTP/collector telemetry ingestion from PostgreSQL writes,
SHA-256 batch sealing, and ML classification using Redis Streams consumer groups
(XADD / XGROUP CREATE / XREADGROUP / XACK / XAUTOCLAIM).
"""

import hashlib
import json
import logging
from typing import Any, Dict, List, Optional, Tuple

from django.conf import settings
from django.db import IntegrityError

logger = logging.getLogger("cybershield.ingestion.streams")


def get_stream_config() -> Tuple[str, str, int]:
    """Return configured (stream_key, group_name, maxlen)."""
    return (
        getattr(settings, "INGESTION_STREAM_KEY", "cybershield:telemetry:stream"),
        getattr(settings, "INGESTION_STREAM_GROUP", "cybershield-workers"),
        int(getattr(settings, "INGESTION_STREAM_MAXLEN", 10000)),
    )


def get_redis_client():
    """Return a redis.Redis client configured from settings.REDIS_URL."""
    import redis

    url = getattr(settings, "REDIS_URL", "redis://localhost:6379/0")
    kwargs: Dict[str, Any] = {
        "decode_responses": True,
        "socket_connect_timeout": 2.0,
        "socket_timeout": 5.0,
    }
    if str(url).startswith("rediss://"):
        kwargs["ssl_cert_reqs"] = None
    return redis.Redis.from_url(url, **kwargs)


def compute_event_fingerprint(tenant_id: str, event_source: str, payload: Dict[str, Any]) -> str:
    """
    Compute deterministic 64-char idempotency fingerprint for a telemetry record.
    Uses caller-supplied event_id/id when present, otherwise hashes canonical payload.
    """
    canonical = json.dumps(
        {
            "tenant_id": str(tenant_id),
            "event_source": str(event_source),
            "explicit_id": payload.get("event_id") or payload.get("id") if isinstance(payload, dict) else None,
            "payload": payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def ensure_consumer_group(client, stream_key: Optional[str] = None, group_name: Optional[str] = None) -> None:
    """Create the consumer group and stream (MKSTREAM) if they do not exist yet."""
    default_key, default_group, _ = get_stream_config()
    stream_key = stream_key or default_key
    group_name = group_name or default_group
    try:
        client.xgroup_create(stream_key, group_name, id="0", mkstream=True)
    except Exception as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def publish_telemetry_batch(
    tenant_id: str,
    events: List[Dict[str, Any]],
    event_source: str = "SURICATA",
    client=None,
    stream_key: Optional[str] = None,
    maxlen: Optional[int] = None,
) -> List[str]:
    """
    Publish a batch of telemetry events to the Redis Stream in a single pipeline.
    Applies approximate MAXLEN trimming for bounded memory back-pressure.
    """
    if not events:
        return []

    default_key, _, default_maxlen = get_stream_config()
    stream_key = stream_key or default_key
    maxlen = maxlen if maxlen is not None else default_maxlen
    client = client or get_redis_client()

    pipe = client.pipeline(transaction=False)
    for item in events:
        payload = item if isinstance(item, dict) else {"raw": item}
        fingerprint = compute_event_fingerprint(str(tenant_id), event_source, payload)
        fields = {
            "tenant_id": str(tenant_id),
            "event_source": str(event_source),
            "fingerprint": fingerprint,
            "payload": json.dumps(payload, default=str),
        }
        pipe.xadd(stream_key, fields, maxlen=maxlen, approximate=True)

    entry_ids = pipe.execute()
    return [str(eid) for eid in entry_ids]


def _process_stream_entry(fields: Dict[str, Any]) -> Dict[str, Any]:
    """
    Persist one Redis Stream record idempotently and prepare downstream scoring/sealing.
    Returns status metadata: {'status': 'processed'|'duplicate'|'dropped', 'event_id': ..., 'score': bool}
    """
    from authentication.models import Tenant
    from .models import NetworkEvent
    from .tasks import (
        _has_usable_flow_features,
        _normalize_suricata_event,
        create_unscored_suricata_event_and_alert,
    )
    from .utils import normalize_wazuh_alert

    tenant_id = str(fields.get("tenant_id", "")).strip()
    event_source = str(fields.get("event_source", "SURICATA")).upper()
    raw_payload = fields.get("payload", "{}")
    payload = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
    if not isinstance(payload, dict):
        payload = {"raw": payload}

    fingerprint = str(fields.get("fingerprint") or compute_event_fingerprint(tenant_id, event_source, payload))[:64]

    tenant = Tenant.objects.filter(id=tenant_id, is_active=True).first()
    if tenant is None:
        logger.warning(f"[Stream] Dropping event for missing/inactive tenant {tenant_id}.")
        return {"status": "dropped", "event_id": None, "score": False}

    if NetworkEvent.objects.filter(tenant=tenant, stream_event_id=fingerprint).exists():
        return {"status": "duplicate", "event_id": None, "score": False}

    try:
        if event_source == NetworkEvent.Source.SURICATA:
            normalized = _normalize_suricata_event(payload)
            suricata_alert = payload.get("alert", {}) if isinstance(payload.get("alert"), dict) else {}
            signature = str(suricata_alert.get("signature", "Suricata IDS Alert"))[:255]
            severity_num = suricata_alert.get("severity", 2)
            severity_map = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
            suricata_sev = severity_map.get(severity_num, "MEDIUM")

            if _has_usable_flow_features(payload):
                event = NetworkEvent.objects.create(
                    tenant=tenant,
                    raw_data=payload,
                    log_hash="",
                    event_source=NetworkEvent.Source.SURICATA,
                    stream_event_id=fingerprint,
                    **normalized,
                )
                return {"status": "processed", "event_id": str(event.id), "score": True}

            event, _ = create_unscored_suricata_event_and_alert(
                tenant=tenant,
                suricata_event=payload,
                normalized=normalized,
                signature=signature,
                suricata_sev=suricata_sev,
                stream_event_id=fingerprint,
                queue_rehash=False,
            )
            return {"status": "processed", "event_id": str(event.id), "score": False}

        # Wazuh / generic normalized event path
        norm = normalize_wazuh_alert(payload, tenant)
        norm["log_hash"] = ""
        norm["stream_event_id"] = fingerprint
        event = NetworkEvent.objects.create(**norm)
        return {"status": "processed", "event_id": str(event.id), "score": True}

    except IntegrityError:
        return {"status": "duplicate", "event_id": None, "score": False}


def _dispatch_downstream_batch(rehash_ids: List[str], score_ids: List[str], dispatch_async: bool = True) -> None:
    """Seal ingested batch under per-tenant locking and score flow events."""
    from detection.tasks import classify_network_event, rehash_event_batch

    if rehash_ids:
        if dispatch_async:
            rehash_event_batch.delay(rehash_ids)
        else:
            rehash_event_batch(rehash_ids)

    for ev_id in score_ids:
        if dispatch_async:
            classify_network_event.delay(ev_id)
        else:
            classify_network_event(ev_id)


def _consume_entries(
    client,
    stream_key: str,
    group_name: str,
    entries: List[Tuple[str, Dict[str, Any]]],
    dispatch_async: bool = True,
) -> Dict[str, int]:
    """Process decoded stream entries, dispatch downstream jobs, and XACK handled IDs."""
    acked_ids: List[str] = []
    rehash_ids: List[str] = []
    score_ids: List[str] = []
    duplicates = 0
    dropped = 0
    errors = 0

    for entry_id, fields in entries:
        try:
            res = _process_stream_entry(fields)
            status_val = res["status"]
            if status_val == "processed":
                ev_id = res["event_id"]
                if ev_id:
                    rehash_ids.append(ev_id)
                    if res["score"]:
                        score_ids.append(ev_id)
                acked_ids.append(entry_id)
            elif status_val == "duplicate":
                duplicates += 1
                acked_ids.append(entry_id)
            else:
                dropped += 1
                acked_ids.append(entry_id)
        except Exception as exc:
            errors += 1
            logger.error(f"[Stream] Failed processing entry {entry_id}: {exc}")

    if rehash_ids or score_ids:
        _dispatch_downstream_batch(rehash_ids, score_ids, dispatch_async=dispatch_async)

    if acked_ids:
        client.xack(stream_key, group_name, *acked_ids)

    return {
        "consumed": len(entries),
        "processed": len(rehash_ids),
        "acked": len(acked_ids),
        "duplicates_skipped": duplicates,
        "dropped": dropped,
        "errors": errors,
    }


def consume_stream_batch(
    consumer_name: str = "worker-1",
    batch_size: int = 50,
    block_ms: Optional[int] = 200,
    client=None,
    stream_key: Optional[str] = None,
    group_name: Optional[str] = None,
    dispatch_async: bool = True,
) -> Dict[str, int]:
    """Read and process one batch via XREADGROUP and acknowledge processed IDs."""
    default_key, default_group, _ = get_stream_config()
    stream_key = stream_key or default_key
    group_name = group_name or default_group
    client = client or get_redis_client()

    ensure_consumer_group(client, stream_key=stream_key, group_name=group_name)
    response = client.xreadgroup(
        group_name,
        consumer_name,
        {stream_key: ">"},
        count=batch_size,
        block=block_ms,
    )
    entries: List[Tuple[str, Dict[str, Any]]] = []
    if response:
        for _stream, stream_entries in response:
            entries.extend(stream_entries)

    if not entries:
        return {"consumed": 0, "processed": 0, "acked": 0, "duplicates_skipped": 0, "dropped": 0, "errors": 0}

    return _consume_entries(client, stream_key, group_name, entries, dispatch_async=dispatch_async)


def claim_stale_pending(
    consumer_name: str = "worker-1",
    min_idle_ms: int = 60000,
    count: int = 50,
    client=None,
    stream_key: Optional[str] = None,
    group_name: Optional[str] = None,
    dispatch_async: bool = True,
) -> Dict[str, int]:
    """Reclaim stalled pending entries from crashed consumers via XAUTOCLAIM."""
    default_key, default_group, _ = get_stream_config()
    stream_key = stream_key or default_key
    group_name = group_name or default_group
    client = client or get_redis_client()

    ensure_consumer_group(client, stream_key=stream_key, group_name=group_name)
    claimed_result = client.xautoclaim(
        stream_key,
        group_name,
        consumer_name,
        min_idle_time=min_idle_ms,
        start_id="0-0",
        count=count,
    )
    entries = claimed_result[1] if isinstance(claimed_result, (list, tuple)) and len(claimed_result) >= 2 else []
    if not entries:
        return {"consumed": 0, "processed": 0, "acked": 0, "duplicates_skipped": 0, "dropped": 0, "errors": 0}

    return _consume_entries(client, stream_key, group_name, entries, dispatch_async=dispatch_async)


def get_stream_metrics(
    client=None,
    stream_key: Optional[str] = None,
    group_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Return Redis Stream depth, pending messages, and consumer group diagnostics."""
    default_key, default_group, maxlen = get_stream_config()
    stream_key = stream_key or default_key
    group_name = group_name or default_group

    try:
        client = client or get_redis_client()
        stream_length = int(client.xlen(stream_key))
        pending_count = 0
        consumers = 0
        lag = None

        try:
            groups = client.xinfo_groups(stream_key)
            for grp in groups:
                if grp.get("name") == group_name:
                    pending_count = int(grp.get("pending", 0))
                    consumers = int(grp.get("consumers", 0))
                    if grp.get("lag") is not None:
                        lag = int(grp["lag"])
                    break
        except Exception:
            pass

        return {
            "available": True,
            "stream_key": stream_key,
            "group_name": group_name,
            "maxlen": maxlen,
            "stream_length": stream_length,
            "pending_count": pending_count,
            "consumers": consumers,
            "lag": lag,
        }
    except Exception as exc:
        return {
            "available": False,
            "stream_key": stream_key,
            "group_name": group_name,
            "maxlen": maxlen,
            "error": str(exc)[:120],
        }
