"""
Detection Celery Tasks
ML classification of network events, SHAP explanation generation,
confidence-gated automated playbook execution engine.

Drawback mitigations implemented here:
  1. Confidence Gate: AUTO playbooks only fire at confidence ≥ 0.85 AND
     severity HIGH/CRITICAL — preventing false-positive business disruptions.
  2. Async SHAP: Explanations are computed in a separate Celery task so they
     never block the <50ms inference latency budget.
"""

import asyncio
import logging
import ipaddress
import os
import subprocess
import shlex
import threading
import time
from datetime import datetime, timedelta, timezone
from celery import shared_task

logger = logging.getLogger("cybershield.detection.tasks")
_WS_LOG_LOCK = threading.Lock()
_LAST_WS_FAIL_LOG_MONO = 0.0
_WS_BROADCAST_TIMEOUT_SECONDS = 1.5
_WS_FAIL_LOG_INTERVAL_SECONDS = 60.0
_STAGE2_ERR_LOCK = threading.Lock()
_LAST_STAGE2_ERR_MONO = 0.0
_STAGE2_ERR_INTERVAL_SECONDS = 60.0
_REJECT_LOG_LOCK = threading.Lock()
_LAST_REJECT_LOG_MONO = 0.0
_REJECT_LOG_INTERVAL_SECONDS = 60.0
_REJECT_AGG_COUNTS: dict[tuple[str, str, str], int] = {}


def _log_rejected_aggregated(tenant_id, ip_str: str, reason: str, force_flush: bool = False) -> bool:
    """
    Aggregate REJECTED playbook logs and emit at most one summary line per 60 seconds
    (with counts instead of one log line per event). First rejection emits immediately.
    Returns True if a log line was emitted on this call.
    """
    global _LAST_REJECT_LOG_MONO
    key = (str(tenant_id), str(ip_str), str(reason))
    now_m = time.monotonic()
    summary_parts = None
    total_count = 0
    with _REJECT_LOG_LOCK:
        _REJECT_AGG_COUNTS[key] = _REJECT_AGG_COUNTS.get(key, 0) + 1
        elapsed = now_m - _LAST_REJECT_LOG_MONO
        if force_flush or _LAST_REJECT_LOG_MONO == 0.0 or elapsed >= _REJECT_LOG_INTERVAL_SECONDS:
            total_count = sum(_REJECT_AGG_COUNTS.values())
            items = sorted(_REJECT_AGG_COUNTS.items(), key=lambda kv: -kv[1])[:5]
            summary_parts = "; ".join(
                f"tenant={k[0]} ip={k[1]} count={v} ({k[2]})" for k, v in items
            )
            _REJECT_AGG_COUNTS.clear()
            _LAST_REJECT_LOG_MONO = now_m
    if summary_parts:
        logger.warning(f"[Playbook REJECTED Summary] total={total_count}: {summary_parts}")
        return True
    return False


def _record_rejected_execution(playbook, alert, ip_for_db: str | None, ip_label: str, reason: str, dry_run: bool) -> str:
    """
    Record at most one REJECTED PlaybookExecution per (tenant, ip, reason) per 10 minutes,
    incrementing repeat_count on repeats inside the window.
    """
    from django.db import transaction
    from django.db.models import F
    from .models import PlaybookExecution

    now = datetime.now(tz=timezone.utc)
    window_start = now - timedelta(minutes=10)
    with transaction.atomic():
        existing = (
            PlaybookExecution.objects.select_for_update()
            .filter(
                playbook__tenant=playbook.tenant,
                status=PlaybookExecution.ExecStatus.REJECTED,
                target_ip=ip_for_db,
                stderr=reason,
                executed_at__gte=window_start,
            )
            .order_by("-executed_at")
            .first()
        )
        if existing is not None:
            PlaybookExecution.objects.filter(pk=existing.pk).update(
                repeat_count=F("repeat_count") + 1,
                completed_at=now,
            )
            exec_id = str(existing.id)
        else:
            ex = PlaybookExecution.objects.create(
                playbook=playbook,
                alert=alert,
                target_ip=ip_for_db,
                status=PlaybookExecution.ExecStatus.REJECTED,
                stderr=reason,
                is_dry_run=dry_run,
                repeat_count=1,
                completed_at=now,
            )
            exec_id = str(ex.id)
    _log_rejected_aggregated(playbook.tenant_id, ip_label, reason)
    return exec_id

# ── Confidence Gate Configuration ─────────────────────────────────────────────
# AUTO playbooks only fire when BOTH conditions are met:
#   1. confidence >= AUTO_PLAYBOOK_MIN_CONFIDENCE
#   2. severity in AUTO_PLAYBOOK_MIN_SEVERITIES
#   3. For the 7 CIC families, class must also be in AUTO_CONTAIN_CLASSES
# Alerts below these gates are created and held for analyst review
# (playbook_gated=True). Legacy labels preserve their prior behaviour.
AUTO_PLAYBOOK_MIN_CONFIDENCE = 0.85
AUTO_PLAYBOOK_MIN_SEVERITIES = {"HIGH", "CRITICAL"}
CIC7_ATTACK_FAMILIES = frozenset({
    "BENIGN",
    "DOS_DDOS",
    "PORTSCAN",
    "BRUTEFORCE",
    "WEBATTACK",
    "BOT",
    "INFILTRATION",
})
DEFAULT_AUTO_CONTAIN_CLASSES = ("DOS_DDOS", "BRUTEFORCE")


def _get_auto_contain_classes() -> set[str]:
    """Return the configured allowlist of CIC-7 families permitted for auto-containment."""
    try:
        from django.conf import settings as django_settings
        if django_settings.configured and hasattr(django_settings, "AUTO_CONTAIN_CLASSES"):
            val = getattr(django_settings, "AUTO_CONTAIN_CLASSES")
            if isinstance(val, str):
                return {c.strip().upper() for c in val.split(",") if c.strip()}
            return {str(c).strip().upper() for c in (val or []) if str(c).strip()}
    except Exception:
        pass
    env_val = os.environ.get("AUTO_CONTAIN_CLASSES")
    if env_val is not None:
        return {c.strip().upper() for c in env_val.split(",") if c.strip()}
    return set(DEFAULT_AUTO_CONTAIN_CLASSES)


@shared_task(bind=True, max_retries=2, default_retry_delay=5)
def classify_network_event(self, event_id: str):
    """
    Celery task: Run ML inference on a NetworkEvent and create an Alert if threat detected.

    Pipeline:
    1. Load NetworkEvent by ID
    2. Extract feature vector from raw_data
    3. Run Random Forest classifier (predict)
    4. Update NetworkEvent with classification result
    5. If threat detected → create Alert record
    6. Broadcast Alert via WebSocket to tenant group
    7. Log inference in MLInferenceLog
    8. Dispatch async SHAP explanation task
    9. Apply confidence gate before firing auto-playbooks
    """
    from ingestion.models import NetworkEvent
    from .models import Alert, MLInferenceLog
    from .core_ml.inference import classifier

    try:
        event = NetworkEvent.objects.select_related("tenant").get(id=event_id)
    except NetworkEvent.DoesNotExist:
        logger.error(f"NetworkEvent {event_id} not found.")
        return

    # ── Preserve any Suricata signature metadata separately from ML output ────
    suricata_alert = (
        event.raw_data.get("alert", {})
        if isinstance(event.raw_data, dict) and isinstance(event.raw_data.get("alert"), dict)
        else {}
    )
    suricata_sig = str(suricata_alert.get("signature", ""))[:255]
    suricata_sev_map = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
    suricata_sev = (
        suricata_sev_map.get(suricata_alert.get("severity"), "MEDIUM")
        if suricata_alert
        else ""
    )

    model_unavailable = False
    if not classifier.is_loaded:
        try:
            classifier.load()
        except Exception as exc:
            logger.critical(f"[ML] Classifier unavailable for event {event_id}: {exc}")
            model_unavailable = True

    if model_unavailable or not classifier.is_loaded:
        NetworkEvent.objects.filter(id=event_id).update(
            ml_classification="UNSCORED",
            ml_confidence=None,
            is_threat=bool(suricata_sig),
        )
        if suricata_sig:
            alert = Alert.objects.create(
                tenant=event.tenant,
                network_event=event,
                title=f"[Suricata] {suricata_sig}"[:255],
                description=(
                    f"Suricata signature triggered: '{suricata_sig}' ({suricata_sev}). "
                    "ML model unavailable; marked UNSCORED with auto-containment disabled."
                ),
                severity=suricata_sev or "LOW",
                attack_type=Alert.AttackType.UNSCORED,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                ml_confidence=None,
                suricata_signature=suricata_sig,
                suricata_severity=suricata_sev,
                playbook_gated=True,
            )
            _broadcast_alert(alert)
        return {
            "prediction": "UNSCORED",
            "confidence": None,
            "is_threat": bool(suricata_sig),
            "model_unavailable": True,
        }

    # ── Feature extraction ────────────────────────────────────────────────────
    features, missing_features = extract_features_with_status(
        event.raw_data,
        expected_columns=classifier.required_feature_columns,
    )
    features_incomplete = bool(missing_features)
    if features_incomplete:
        logger.warning(
            f"[ML] NetworkEvent {event_id} has incomplete telemetry "
            f"({len(missing_features)} missing feature(s)): {missing_features}; "
            "skipping scoring and marking UNSCORED."
        )
        NetworkEvent.objects.filter(id=event_id).update(
            ml_classification="UNSCORED",
            ml_confidence=None,
            is_threat=bool(suricata_sig),
            features_incomplete=True,
            missing_features=missing_features,
        )
        if suricata_sig:
            alert = Alert.objects.create(
                tenant=event.tenant,
                network_event=event,
                title=f"[Suricata] {suricata_sig}"[:255],
                description=(
                    f"Suricata signature triggered: '{suricata_sig}' ({suricata_sev}). "
                    f"Telemetry incomplete ({len(missing_features)} missing feature(s)); "
                    "marked UNSCORED with auto-containment disabled."
                ),
                severity=suricata_sev or "LOW",
                attack_type=Alert.AttackType.UNSCORED,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                ml_confidence=None,
                suricata_signature=suricata_sig,
                suricata_severity=suricata_sev,
                playbook_gated=True,
            )
            _broadcast_alert(alert)
        return {
            "prediction": "UNSCORED",
            "confidence": None,
            "is_threat": bool(suricata_sig),
            "features_incomplete": True,
        }

    import time
    start = time.perf_counter()
    prediction, confidence = classifier.predict(features)
    elapsed_ms = (time.perf_counter() - start) * 1000

    # ── Optional Stage-2 Hybrid Cascade (off | shadow | active) ───────────────
    stage2_payload = None
    if prediction not in ("UNSCORED", "UNKNOWN"):
        from .core_ml.stage2 import get_stage2_mode, get_stage2_policy, stage2_runtime

        s2_mode = get_stage2_mode()
        if s2_mode in ("shadow", "active"):
            rf_probs = classifier.get_last_rf_probs(prediction, confidence) or {
                prediction: float(confidence)
            }
            try:
                if s2_mode == "shadow":
                    stage2_payload = stage2_runtime.score_shadow(
                        event.tenant_id,
                        event.source_ip,
                        features,
                        rf_probs,
                    )
                else:
                    s2_policy = get_stage2_policy()
                    s2_res = stage2_runtime.score(
                        event.tenant_id,
                        event.source_ip,
                        features,
                        rf_probs,
                        policy=s2_policy,
                    )
                    if (
                        s2_res
                        and not s2_res.get("features_incomplete")
                        and s2_res.get("label") not in (None, "UNSCORED")
                    ):
                        stage2_payload = {
                            "mode": "active",
                            "policy": s2_policy,
                            "label": s2_res["label"],
                            "confidence": s2_res["confidence"],
                            "route": s2_res["route"],
                            "rf_only": {
                                "label": prediction,
                                "confidence": confidence,
                                "route": "rf",
                            },
                        }
                        prediction = s2_res["label"]
                        confidence = float(s2_res["confidence"])
            except Exception as exc:
                global _LAST_STAGE2_ERR_MONO
                now_m = time.monotonic()
                should_log = False
                with _STAGE2_ERR_LOCK:
                    if now_m - _LAST_STAGE2_ERR_MONO >= _STAGE2_ERR_INTERVAL_SECONDS:
                        _LAST_STAGE2_ERR_MONO = now_m
                        should_log = True
                if should_log:
                    logger.warning(f"[Stage2] Falling back to RF (logged max 1/min): {exc}")
                stage2_payload = None

    # ── Update NetworkEvent ───────────────────────────────────────────────────
    benign_labels = {"NORMAL", "BENIGN", getattr(classifier, "benign_class", "BENIGN")}
    is_threat = prediction not in benign_labels
    NetworkEvent.objects.filter(id=event_id).update(
        ml_classification=prediction,
        ml_confidence=confidence,
        is_threat=is_threat,
        features_incomplete=False,
        missing_features=[],
    )

    # ── Log inference ─────────────────────────────────────────────────────────
    MLInferenceLog.objects.create(
        network_event=event,
        input_features=features,
        prediction=prediction,
        confidence=confidence,
        model_version=getattr(classifier, "_model_version", "v1.0"),
        inference_time_ms=round(elapsed_ms, 2),
        dataset_source=classifier.dataset_source,
        stage2=stage2_payload,
        # SHAP is computed lazily on demand via ensure_shap_explanation()
    )

    # ── Create Alert if ML detected threat OR Suricata rule fired ─────────────
    if is_threat or suricata_sig:
        severity = _confidence_to_severity(prediction, confidence) if is_threat else (suricata_sev or "LOW")
        gated = _should_gate_playbook(
            severity,
            confidence,
            attack_type=prediction,
            features_incomplete=False,
        )
        title = (
            f"[Suricata] {suricata_sig}"
            if suricata_sig
            else f"{prediction} Attack Detected from {event.source_ip or 'Unknown'}"
        )

        incomplete_note = (
            f" Telemetry incomplete ({len(missing_features)} missing feature(s)); auto-containment suppressed."
            if features_incomplete
            else ""
        )
        alert = Alert.objects.create(
            tenant=event.tenant,
            network_event=event,
            title=title[:255],
            description=(
                f"ML classifier identified {prediction} pattern "
                f"with {confidence:.1%} confidence "
                f"[{classifier.dataset_source} model]."
                + (f" Suricata signature: '{suricata_sig}' ({suricata_sev})." if suricata_sig else "")
                + incomplete_note
                + (
                    f" Auto-response held: confidence {confidence:.1%} below "
                    f"{AUTO_PLAYBOOK_MIN_CONFIDENCE:.0%} threshold or non-eligible class — analyst review required."
                    if (gated and not features_incomplete) else ""
                )
            ),
            severity=severity,
            attack_type=prediction if prediction in dict(Alert.AttackType.choices) else Alert.AttackType.UNKNOWN,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            ml_confidence=confidence,
            suricata_signature=suricata_sig,
            suricata_severity=suricata_sev,
            playbook_gated=gated,
        )
        logger.info(
            f"Alert created: [{severity}] {alert.title} "
            f"(prediction={prediction}, confidence={confidence:.2f}, gated={gated})"
        )

        # Broadcast via WebSocket
        _broadcast_alert(alert)

        # ── Confidence Gate: only fire AUTO playbooks when safe ───────────────
        if not gated:
            _auto_trigger_playbooks(alert)
        else:
            logger.info(
                f"[Gate] Auto-playbook suppressed for alert {alert.id} — "
                f"prediction={prediction}, confidence={confidence:.2f}, severity={severity}"
            )

    return {"prediction": prediction, "confidence": confidence, "is_threat": is_threat}


def ensure_shap_explanation(inference_log, top_n: int = 8) -> list:
    """
    Compute and persist SHAP attribution on demand for an MLInferenceLog.

    Returns the cached/saved explanation list if already present, or computes it
    lazily and saves MLInferenceLog.shap_explanation. Returns [] when unavailable.
    Reusable by future escalation/forensic workflows.
    """
    if inference_log is None:
        return []
    if inference_log.shap_explanation:
        return inference_log.shap_explanation
    if not inference_log.input_features:
        return []

    from .core_ml.inference import classifier

    if not classifier.is_loaded:
        try:
            classifier.load()
        except Exception as exc:
            logger.warning(f"Cannot load classifier for SHAP explanation: {exc}")
            return []

    try:
        explanation = classifier.explain(inference_log.input_features, top_n=top_n)
    except Exception as exc:
        logger.warning(f"SHAP explanation generation failed for log {inference_log.id}: {exc}")
        return []

    if explanation:
        inference_log.shap_explanation = explanation
        inference_log.save(update_fields=["shap_explanation"])
    return explanation or []


@shared_task(bind=True, max_retries=1, default_retry_delay=10)
def generate_shap_explanation(self, log_entry_id: str, features: dict = None):
    """Backwards-compatible Celery wrapper delegating to ensure_shap_explanation()."""
    from .models import MLInferenceLog

    try:
        log_entry = MLInferenceLog.objects.get(id=log_entry_id)
    except MLInferenceLog.DoesNotExist:
        logger.warning(f"MLInferenceLog {log_entry_id} not found for SHAP.")
        return []

    if features and not log_entry.input_features:
        log_entry.input_features = features
    return ensure_shap_explanation(log_entry, top_n=10)


def _first_present(sources: list[dict], keys: tuple[str, ...]):
    """Return the first non-None numeric value found across source dicts, or None."""
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in keys:
            if key in src and src[key] is not None:
                val = src[key]
                if isinstance(val, bool):
                    return 1.0 if val else 0.0
                try:
                    return float(val)
                except (TypeError, ValueError):
                    continue
    return None


def _parse_flow_duration_us(flow: dict, sources: list[dict]) -> float | None:
    """Extract flow duration in microseconds without guessing when absent."""
    explicit = _first_present(sources, ("flow_duration", "Flow Duration"))
    if explicit is not None:
        return explicit

    if isinstance(flow, dict):
        if flow.get("duration") is not None:
            try:
                return float(flow["duration"]) * 1_000_000.0
            except (TypeError, ValueError):
                pass
        start_str, end_str = flow.get("start"), flow.get("end")
        if start_str and end_str:
            try:
                t_start = datetime.fromisoformat(str(start_str).replace("Z", "+00:00"))
                t_end = datetime.fromisoformat(str(end_str).replace("Z", "+00:00"))
                return max(0.0, (t_end - t_start).total_seconds() * 1_000_000.0)
            except (TypeError, ValueError):
                pass

    # Fallback: legacy NSL-style duration (seconds) inside data/raw_data
    sec_val = _first_present(sources, ("duration",))
    if sec_val is not None:
        return sec_val * 1_000_000.0
    return None


def extract_features_with_status(
    raw_data: dict,
    expected_columns: list[str] | None = None,
) -> tuple[dict, list[str]]:
    """
    Extract ML features from Wazuh/Suricata/simulator raw_data without
    silently defaulting missing features to zero.

    Returns:
        (extracted_features_dict, missing_feature_names)
    """
    from .core_ml.inference import (
        CIC_FEATURE_COLUMNS,
        CIC_RAW_HEADER_ALIASES,
        NSL_FEATURE_COLUMNS,
    )

    if not isinstance(raw_data, dict):
        raw_data = {}

    data = raw_data.get("data") if isinstance(raw_data.get("data"), dict) else {}
    suricata = raw_data.get("flow") if isinstance(raw_data.get("flow"), dict) else {}
    tcp = raw_data.get("tcp") if isinstance(raw_data.get("tcp"), dict) else {}
    ml_features = raw_data.get("ml_features") if isinstance(raw_data.get("ml_features"), dict) else {}
    sources = [ml_features, data, suricata, raw_data]

    features: dict[str, float] = {}

    # 1. Direct/alias extraction for CIC-IDS2017 & NSL-KDD numeric fields
    flow_duration = _parse_flow_duration_us(suricata, sources)
    if flow_duration is not None:
        features["flow_duration"] = flow_duration

    alias_groups = {
        "fwd_packets": ("fwd_packets", "Total Fwd Packets", "pkts_toserver"),
        "bwd_packets": ("bwd_packets", "Total Backward Packets", "pkts_toclient"),
        "src_bytes": ("src_bytes", "Total Length of Fwd Packets", "bytes_toserver"),
        "dst_bytes": ("dst_bytes", "Total Length of Bwd Packets", "bytes_toclient"),
        "fwd_pkt_len_mean": ("fwd_pkt_len_mean", "Fwd Packet Length Mean"),
        "bwd_pkt_len_mean": ("bwd_pkt_len_mean", "Bwd Packet Length Mean"),
        "flow_bytes_s": ("flow_bytes_s", "Flow Bytes/s"),
        "flow_packets_s": ("flow_packets_s", "Flow Packets/s"),
        "flow_iat_mean": ("flow_iat_mean", "Flow IAT Mean"),
        "fwd_iat_mean": ("fwd_iat_mean", "Fwd IAT Mean"),
        "bwd_iat_mean": ("bwd_iat_mean", "Bwd IAT Mean"),
        "fwd_psh_flags": ("fwd_psh_flags", "Fwd PSH Flags"),
        "down_up_ratio": ("down_up_ratio", "Down/Up Ratio"),
    }
    for canon, keys in alias_groups.items():
        val = _first_present(sources, keys)
        if val is not None:
            features[canon] = val

    # 2. Derivations from real telemetry when inputs are present
    if "fwd_pkt_len_mean" not in features and "src_bytes" in features and "fwd_packets" in features:
        features["fwd_pkt_len_mean"] = (
            features["src_bytes"] / features["fwd_packets"] if features["fwd_packets"] > 0 else 0.0
        )

    if "bwd_pkt_len_mean" not in features and "dst_bytes" in features and "bwd_packets" in features:
        features["bwd_pkt_len_mean"] = (
            features["dst_bytes"] / features["bwd_packets"] if features["bwd_packets"] > 0 else 0.0
        )

    if (
        "flow_bytes_s" not in features
        and "src_bytes" in features
        and "dst_bytes" in features
        and "flow_duration" in features
    ):
        dur_s = features["flow_duration"] / 1_000_000.0
        features["flow_bytes_s"] = (
            (features["src_bytes"] + features["dst_bytes"]) / dur_s if dur_s > 0 else 0.0
        )

    if (
        "flow_packets_s" not in features
        and "fwd_packets" in features
        and "bwd_packets" in features
        and "flow_duration" in features
    ):
        dur_s = features["flow_duration"] / 1_000_000.0
        features["flow_packets_s"] = (
            (features["fwd_packets"] + features["bwd_packets"]) / dur_s if dur_s > 0 else 0.0
        )

    if "down_up_ratio" not in features and "fwd_packets" in features and "bwd_packets" in features:
        features["down_up_ratio"] = (
            features["bwd_packets"] / features["fwd_packets"] if features["fwd_packets"] > 0 else 0.0
        )

    # 3. TCP flag counts (explicit, or from raw_data.tcp, or 0 for non-TCP)
    proto_raw = str(raw_data.get("proto", data.get("protocol_type", ""))).upper()
    has_tcp_block = isinstance(raw_data.get("tcp"), dict)
    tcp_flag_specs = {
        "fin_flag_count": ("fin", ("fin_flag_count", "FIN Flag Count")),
        "syn_flag_count": ("syn", ("syn_flag_count", "SYN Flag Count")),
        "rst_flag_count": ("rst", ("rst_flag_count", "RST Flag Count")),
        "psh_flag_count": ("psh", ("psh_flag_count", "PSH Flag Count")),
        "ack_flag_count": ("ack", ("ack_flag_count", "ACK Flag Count")),
        "urg_flag_count": ("urg", ("urg_flag_count", "URG Flag Count")),
    }
    for canon, (tcp_key, alias_keys) in tcp_flag_specs.items():
        val = _first_present(sources, alias_keys)
        if val is not None:
            features[canon] = val
        elif has_tcp_block:
            raw_flag = tcp.get(tcp_key, 0)
            features[canon] = (1.0 if raw_flag else 0.0) if isinstance(raw_flag, bool) else float(raw_flag or 0)
        elif proto_raw in ("UDP", "ICMP"):
            features[canon] = 0.0

    # 4. Copy any NSL-KDD features actually present in telemetry (no silent zeros)
    for col in NSL_FEATURE_COLUMNS:
        if col not in features:
            val = _first_present(sources, (col,))
            if val is not None:
                features[col] = val

    # Also support raw CIC headers if expected_columns uses them
    for raw_hdr, canon in CIC_RAW_HEADER_ALIASES.items():
        if canon in features and raw_hdr not in features:
            features[raw_hdr] = features[canon]

    target_cols = list(expected_columns) if expected_columns is not None else list(CIC_FEATURE_COLUMNS)
    missing = [col for col in target_cols if col not in features or features[col] is None]
    return features, missing


def _extract_features(raw_data: dict) -> dict:
    """Extract ML feature values from Wazuh/Suricata raw_data payload."""
    features, _ = extract_features_with_status(raw_data)
    return features


def _confidence_to_severity(attack_type: str, confidence: float) -> str:
    """Map CIC-7 / legacy attack type and ML confidence to Alert severity."""
    if attack_type in ("NORMAL", "BENIGN", "UNSCORED", "UNKNOWN"):
        return "INFO" if attack_type in ("NORMAL", "BENIGN") else "LOW"
    if attack_type in ("U2R", "R2L", "INFILTRATION", "WEBATTACK", "BRUTEFORCE") or confidence > 0.95:
        return "CRITICAL"
    elif attack_type in ("DOS", "DOS_DDOS", "BOT") or confidence > 0.85:
        return "HIGH"
    elif attack_type in ("PROBE", "PORTSCAN") or confidence > 0.70:
        return "MEDIUM"
    return "LOW"


def _should_gate_playbook(
    severity: str,
    confidence: float | None,
    attack_type: str | None = None,
    features_incomplete: bool = False,
) -> bool:
    """
    Determine whether an auto-playbook should be suppressed (gated).

    Returns True (gate/suppress) if:
      - telemetry is incomplete (features_incomplete=True), OR
      - confidence is None or below AUTO_PLAYBOOK_MIN_CONFIDENCE, OR
      - attack_type is UNSCORED / UNKNOWN / NORMAL / BENIGN, OR
      - attack_type is one of the 7 CIC families and NOT in AUTO_CONTAIN_CLASSES, OR
      - severity is not in AUTO_PLAYBOOK_MIN_SEVERITIES (HIGH/CRITICAL).
    Legacy labels (DOS, PROBE, R2L, U2R) preserve their existing behaviour.
    """
    if features_incomplete:
        return True
    if confidence is None:
        return True
    if attack_type in ("UNSCORED", "UNKNOWN", "NORMAL", "BENIGN"):
        return True
    if attack_type in CIC7_ATTACK_FAMILIES and attack_type not in _get_auto_contain_classes():
        return True
    return confidence < AUTO_PLAYBOOK_MIN_CONFIDENCE or severity not in AUTO_PLAYBOOK_MIN_SEVERITIES


def _broadcast_alert(alert) -> None:
    """Send new alert to Django Channels tenant group via Redis with bounded timeout and 1/min error log."""
    global _LAST_WS_FAIL_LOG_MONO
    try:
        from channels.layers import get_channel_layer
        from asgiref.sync import async_to_sync
        from .serializers import AlertSerializer

        channel_layer = get_channel_layer()
        group_name = f"alerts_{alert.tenant_id}"
        payload = {
            "type": "alert.new",
            "alert": AlertSerializer(alert).data,
        }

        async def _send_with_timeout():
            await asyncio.wait_for(
                channel_layer.group_send(group_name, payload),
                timeout=_WS_BROADCAST_TIMEOUT_SECONDS,
            )

        async_to_sync(_send_with_timeout)()
    except Exception as exc:
        now = time.monotonic()
        should_log = False
        with _WS_LOG_LOCK:
            if now - _LAST_WS_FAIL_LOG_MONO >= _WS_FAIL_LOG_INTERVAL_SECONDS:
                _LAST_WS_FAIL_LOG_MONO = now
                should_log = True
        if should_log:
            logger.warning(f"WebSocket broadcast failed (logged max 1/min): {exc}")


def _auto_trigger_playbooks(alert) -> None:
    """Auto-execute any playbooks configured for this severity level."""
    event = getattr(alert, "network_event", None)
    disallowed_cic7 = (
        alert.attack_type in CIC7_ATTACK_FAMILIES
        and alert.attack_type not in _get_auto_contain_classes()
    )
    if (
        alert.playbook_gated
        or alert.ml_confidence is None
        or alert.attack_type in ("UNSCORED", "UNKNOWN", "NORMAL", "BENIGN")
        or disallowed_cic7
        or (event is not None and getattr(event, "features_incomplete", False))
    ):
        logger.info(
            f"[Gate] Refusing auto-playbook for alert {alert.id} "
            f"(gated={alert.playbook_gated}, attack_type={alert.attack_type}, "
            f"confidence={alert.ml_confidence}, incomplete={getattr(event, 'features_incomplete', False)})"
        )
        return

    from .models import Playbook
    auto_playbooks = Playbook.objects.filter(
        tenant=alert.tenant,
        trigger_mode=Playbook.TriggerMode.AUTO,
        trigger_severity=alert.severity,
        is_active=True,
    )
    for playbook in auto_playbooks:
        execute_playbook.delay(str(playbook.id), str(alert.id), alert.source_ip)


@shared_task(bind=True, max_retries=1)
def execute_playbook(self, playbook_id: str, alert_id: str = None, target_ip: str = None, dry_run: bool = False):
    """
    Celery task: Execute a security response playbook.

    Runs each command in the playbook's command list sequentially,
    substituting {ip} with target_ip where applicable.
    Full stdout/stderr are captured and saved to PlaybookExecution.

    Note: This task is only called by _auto_trigger_playbooks() when the
    confidence gate passes (confidence >= 0.85 AND severity HIGH/CRITICAL),
    preventing false-positive business disruption.
    """
    from .models import Playbook, PlaybookExecution, Alert

    try:
        playbook = Playbook.objects.get(id=playbook_id)
    except Playbook.DoesNotExist:
        logger.error(f"Playbook {playbook_id} not found.")
        return

    alert = None
    if alert_id:
        alert = Alert.objects.filter(id=alert_id).first()

    from .containment import (
        _normalize_ip,
        check_and_enforce_active_block_cap,
        compute_auto_block_expires_at,
        find_active_block_or_queued_command,
        get_online_agent_for_tenant,
        is_blockable_ip,
        queue_block_command,
    )

    if target_ip:
        allowed, reject_reason = is_blockable_ip(playbook.tenant, target_ip)
        if not allowed:
            try:
                ip_for_db = str(_normalize_ip(target_ip))
            except ValueError:
                ip_for_db = None
            return _record_rejected_execution(
                playbook, alert, ip_for_db, str(target_ip), reject_reason, dry_run
            )
        safe_ip = str(_normalize_ip(target_ip))

        if not dry_run:
            cap_ok, cap_reason = check_and_enforce_active_block_cap(playbook.tenant, safe_ip)
            if not cap_ok:
                return _record_rejected_execution(
                    playbook, alert, safe_ip, safe_ip, cap_reason, dry_run
                )

            existing_blk, existing_cmd = find_active_block_or_queued_command(playbook.tenant, safe_ip)
            if existing_blk is not None or existing_cmd is not None:
                from django.db.models import F
                from .models import IPBlocklist
                now_utc = datetime.now(tz=timezone.utc)
                new_exp = compute_auto_block_expires_at(now=now_utc)
                if existing_cmd is not None and new_exp > existing_cmd.expires_at:
                    existing_cmd.expires_at = new_exp
                    existing_cmd.save(update_fields=["expires_at"])
                if existing_blk is not None and (existing_blk.expires_at is None or new_exp > existing_blk.expires_at):
                    existing_blk.expires_at = new_exp
                    existing_blk.save(update_fields=["expires_at"])
                ref_exec_id = (
                    (existing_cmd.playbook_execution_id if existing_cmd else None)
                    or (existing_blk.playbook_execution_id if existing_blk else None)
                )
                if ref_exec_id is not None:
                    PlaybookExecution.objects.filter(pk=ref_exec_id).update(
                        repeat_count=F("repeat_count") + 1,
                        completed_at=now_utc,
                    )
                    return str(ref_exec_id)
                dedup_ex = PlaybookExecution.objects.create(
                    playbook=playbook,
                    alert=alert,
                    target_ip=safe_ip,
                    status=PlaybookExecution.ExecStatus.SIMULATED,
                    stdout=f"[Deduplicated] Active block already covers {safe_ip}.",
                    is_dry_run=False,
                    exit_code=0,
                    completed_at=now_utc,
                )
                return str(dedup_ex.id)
    else:
        safe_ip = "0.0.0.0"

    execution = PlaybookExecution.objects.create(
        playbook=playbook,
        alert=alert,
        target_ip=target_ip,
        status=PlaybookExecution.ExecStatus.RUNNING if not dry_run else PlaybookExecution.ExecStatus.DRY_RUN,
        is_dry_run=dry_run,
    )

    combined_stdout = []
    combined_stderr = []
    final_exit_code = 0
    ran_simulated = False

    try:
        if target_ip and not dry_run:
            online_agent = get_online_agent_for_tenant(playbook.tenant)
            if online_agent is not None:
                cmd_obj = queue_block_command(
                    tenant=playbook.tenant,
                    ip=safe_ip,
                    reason=f"Auto-blocked by playbook: {playbook.name}",
                    alert=alert,
                    playbook_execution=execution,
                    agent=online_agent,
                )
                execution.status = PlaybookExecution.ExecStatus.PENDING
                execution.stdout = (
                    f"[On-Prem Agent '{online_agent.name}'] Queued BlockCommand {cmd_obj.id} "
                    f"for {safe_ip} (expires {cmd_obj.expires_at.isoformat()})."
                )
                execution.exit_code = 0
                execution.save()
                from .models import IPBlocklist
                IPBlocklist.objects.update_or_create(
                    tenant=playbook.tenant,
                    ip_address=safe_ip,
                    defaults={
                        "reason": f"Queued for agent {online_agent.name}: {playbook.name}",
                        "playbook_execution": execution,
                        "is_active": True,
                        "expires_at": cmd_obj.expires_at,
                    },
                )
                return str(execution.id)

        for raw_cmd in playbook.commands:
            # Substitute {ip} placeholder with the validated, normalised IP
            cmd = raw_cmd.format(ip=safe_ip)
            
            # ── Strict Allowlist Validation ──
            # Prevent arbitrary RCE even if an admin modifies the playbook
            ALLOWED_BINARIES = {"iptables", "ufw", "echo"} # echo for testing/simulation
            cmd_parts = shlex.split(cmd)
            if not cmd_parts or cmd_parts[0] not in ALLOWED_BINARIES:
                logger.error(f"Playbook blocked: binary '{cmd_parts[0] if cmd_parts else 'None'}' is not in allowlist.")
                combined_stderr.append(f"Security error: binary '{cmd_parts[0] if cmd_parts else 'None'}' is not allowed.")
                final_exit_code = 127
                break

            logger.info(f"[Playbook '{playbook.name}'] Running: {cmd}" + (" (DRY RUN)" if dry_run else ""))

            if dry_run:
                combined_stdout.append(f"[DRY RUN] Would execute: {cmd}")
                continue

            if cmd_parts[0] == "echo":
                ran_simulated = True

            try:
                result = subprocess.run(
                    cmd_parts,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                combined_stdout.append(f"$ {cmd}\n{result.stdout}")
                if result.stderr:
                    combined_stderr.append(result.stderr)
                if result.returncode != 0:
                    # Host environment without CAP_NET_ADMIN or container permissions
                    logger.warning(f"OS firewall returned {result.returncode}. Falling back to virtual platform rule.")
                    combined_stdout.append(f"[Platform Firewall] Simulated virtual drop rule for {safe_ip} in CyberShield IP Blocklist.")
                    ran_simulated = True
                    final_exit_code = 0
            except FileNotFoundError:
                # Binary not installed on host (Windows dev or minimal container)
                combined_stdout.append(f"$ {cmd}\n[Virtual Firewall] Firewall binary unavailable; action simulated in CyberShield IP Blocklist.")
                ran_simulated = True
                final_exit_code = 0

        if dry_run:
            final_status = PlaybookExecution.ExecStatus.DRY_RUN
        elif final_exit_code != 0:
            final_status = PlaybookExecution.ExecStatus.FAILED
        elif ran_simulated:
            final_status = PlaybookExecution.ExecStatus.SIMULATED
        else:
            final_status = PlaybookExecution.ExecStatus.SUCCESS
        execution.status = final_status
        execution.stdout = "\n".join(combined_stdout)
        execution.stderr = "\n".join(combined_stderr)
        execution.exit_code = final_exit_code
        execution.completed_at = datetime.now(tz=timezone.utc)
        execution.save()

        # Target IP provided and not dry_run -> register in blocklist with TTL
        if target_ip and not dry_run:
            from .models import IPBlocklist
            IPBlocklist.objects.update_or_create(
                tenant=playbook.tenant,
                ip_address=safe_ip,
                defaults={
                    "reason":             f"Auto-blocked by playbook: {playbook.name}",
                    "playbook_execution": execution,
                    "is_active":          True,
                    "expires_at":         compute_auto_block_expires_at(),
                },
            )

    except Exception as exc:
        execution.status = PlaybookExecution.ExecStatus.FAILED
        execution.stderr = str(exc)
        execution.completed_at = datetime.now(tz=timezone.utc)
        execution.save()
        logger.error(f"Playbook execution failed: {exc}")

    return str(execution.id)


@shared_task(bind=True, max_retries=2, default_retry_delay=60)
def rehash_event_batch(self, event_ids: list):
    """
    Async SHA-256 batch hasher with per-tenant row-level locking.

    Serializes sealing per tenant using TenantChainHead.objects.select_for_update()
    inside transaction.atomic() so concurrent workers cannot fork a tenant's
    cryptographic chain, and avoids N+1 per-event queries.
    """
    from django.db import IntegrityError, transaction
    from ingestion.models import NetworkEvent, TenantChainHead
    from ingestion.utils import generate_chained_log_hash

    if not event_ids:
        return 0

    try:
        tenant_ids = list(
            NetworkEvent.objects.filter(id__in=event_ids, log_hash="")
            .values_list("tenant_id", flat=True)
            .distinct()
        )
        total_sealed = 0

        for tenant_id in tenant_ids:
            try:
                TenantChainHead.objects.get_or_create(tenant_id=tenant_id)
            except IntegrityError:
                pass  # Another worker concurrently created the chain head row

            with transaction.atomic():
                head = TenantChainHead.objects.select_for_update().get(tenant_id=tenant_id)

                # Bridge pre-migration sealed rows if TenantChainHead was just initialized
                if head.sequence == 0 and head.last_hash == "GENESIS_BLOCK":
                    existing_last = (
                        NetworkEvent.objects.filter(tenant_id=tenant_id)
                        .exclude(log_hash="")
                        .order_by("-chain_seq", "-ingested_at", "-id")
                        .first()
                    )
                    if existing_last:
                        head.last_hash = existing_last.log_hash
                        head.sequence = existing_last.chain_seq or NetworkEvent.objects.filter(
                            tenant_id=tenant_id
                        ).exclude(log_hash="").count()

                events = list(
                    NetworkEvent.objects.filter(
                        tenant_id=tenant_id,
                        id__in=event_ids,
                        log_hash="",
                    ).order_by("ingested_at", "id")
                )
                if not events:
                    continue

                prev_hash = head.last_hash
                seq = head.sequence
                updates = []

                for event in events:
                    seq += 1
                    event.chain_prev_hash = prev_hash
                    event.chain_seq = seq
                    event.log_hash = generate_chained_log_hash(prev_hash, event.raw_data)
                    prev_hash = event.log_hash
                    updates.append(event)

                NetworkEvent.objects.bulk_update(
                    updates, ["log_hash", "chain_prev_hash", "chain_seq"], batch_size=100
                )
                head.last_hash = prev_hash
                head.sequence = seq
                head.save(update_fields=["last_hash", "sequence", "updated_at"])
                total_sealed += len(updates)
                logger.info(
                    f"[Hash] SHA-256 chain computed for {len(updates)} event(s) "
                    f"on tenant {tenant_id} (head seq={seq})."
                )

        return total_sealed

    except Exception as exc:
        logger.error(f"[Hash] Batch rehash failed: {exc}")
        raise self.retry(exc=exc)
