"""
Live-Pipeline vs Offline Exactness Replay Harness (Phase 2).

Selects the densest non-benign contiguous slice of N flows (default 30,000) from the
held-out CIC-IDS2017 TrafficLabelling test split, runs it in order through:
  1. Offline seq_data window builder + RF + seed-43 ONNX + eval_cascade policies
  2. Live classify_network_event pipeline in STAGE2_MODE=shadow (from empty buffer)
  3. Live classify_network_event pipeline in STAGE2_MODE=active (policy1 + 0.85 gate check)

Verifies train-serve exactness (~100% label agreement, <1e-5 CNN prob diff),
active gate/containment invariants, and writes informational slice metrics to
ml_pipeline/results/replay_<timestamp>.md.
"""

from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import patch

import numpy as np
import pandas as pd
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.test import override_settings

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _ensure_local_db() -> None:
    cfg = connection.settings_dict
    engine = str(cfg.get("ENGINE", "")).lower()
    host = str(cfg.get("HOST", "") or "").strip().lower()
    if "sqlite" in engine:
        return
    if host not in {"", "localhost", "127.0.0.1", "::1"}:
        raise CommandError(
            f"Refusing to run replay_cic_features against non-local database host '{host}'."
        )


def select_densest_attack_slice(labels: np.ndarray, slice_size: int) -> Tuple[int, int, int]:
    """Return (start_idx, end_idx, non_benign_count) for contiguous slice with most non-benign flows."""
    n_total = len(labels)
    if n_total == 0:
        raise ValueError("Cannot select slice from empty label array.")
    n = min(max(1, int(slice_size)), n_total)
    is_attack = (np.asarray(labels) != 0).astype(np.int64)
    if n == n_total:
        return 0, n_total, int(is_attack.sum())
    cs = np.concatenate([[0], np.cumsum(is_attack)])
    counts = cs[n:] - cs[:-n]
    start_idx = int(np.argmax(counts))
    end_idx = start_idx + n
    return start_idx, end_idx, int(counts[start_idx])


def _softmax_batch(logits: np.ndarray) -> np.ndarray:
    x = logits.astype(np.float64)
    x = x - np.max(x, axis=1, keepdims=True)
    exp = np.exp(x)
    return (exp / np.sum(exp, axis=1, keepdims=True)).astype(np.float32)


def _offline_rf_probs(clf_wrapper, raw_features: np.ndarray, class_order: Sequence[str]) -> np.ndarray:
    """Compute aligned (M, C) RF probabilities matching class_order."""
    x = np.asarray(raw_features, dtype=np.float64)
    if clf_wrapper._scaler is not None:
        x = clf_wrapper._scaler.transform(x)
    raw_probs = clf_wrapper._model.predict_proba(x)
    model_classes = getattr(clf_wrapper._model, "classes_", None)
    name_to_pos = {c: idx for idx, c in enumerate(class_order)}
    out = np.zeros((len(raw_features), len(class_order)), dtype=np.float64)
    for col_i in range(raw_probs.shape[1]):
        raw_cls_idx = int(model_classes[col_i]) if model_classes is not None else col_i
        if 0 <= raw_cls_idx < len(clf_wrapper._class_names):
            cname = clf_wrapper._class_names[raw_cls_idx]
            if cname in name_to_pos:
                out[:, name_to_pos[cname]] = raw_probs[:, col_i].astype(np.float64)
    return out


def _offline_cnn_probs(ort_session, ds, batch_size: int = 1024) -> np.ndarray:
    n = len(ds)
    chunks: List[np.ndarray] = []
    for start in range(0, n, batch_size):
        idx = np.arange(start, min(start + batch_size, n))
        xb, mb, _ = ds.get_batch(idx)
        logits = ort_session.run(
            ["logits"],
            {
                "window": xb.numpy().astype(np.float32, copy=False),
                "mask": mb.numpy().astype(np.float32, copy=False),
            },
        )[0]
        chunks.append(_softmax_batch(logits))
    return np.vstack(chunks) if chunks else np.empty((0, 7), dtype=np.float32)


def run_replay_on_slice(
    raw_features: np.ndarray,
    source_ips: Sequence[str],
    y_true: np.ndarray,
    slice_meta: Optional[Dict[str, Any]] = None,
    output_dir: Optional[Path] = None,
    cleanup: bool = True,
) -> Dict[str, Any]:
    """
    Execute Task 2 (shadow parity), Task 3 (active gate/containment), and
    Task 4 (informational slice metrics markdown) on an ordered slice.
    """
    from authentication.models import Tenant
    from detection.core_ml.inference import classifier
    from detection.core_ml.stage2 import HostWindowBuffer, stage2_runtime
    from detection.models import Alert, MLInferenceLog, Playbook, PlaybookExecution
    from detection.tasks import (
        AUTO_PLAYBOOK_MIN_CONFIDENCE,
        AUTO_PLAYBOOK_MIN_SEVERITIES,
        _get_auto_contain_classes,
        classify_network_event,
    )
    from ingestion.models import NetworkEvent
    from ml_pipeline.eval_cascade import cascade_policy_predict
    from ml_pipeline.seq_data import LazyHostSequenceDataset, build_lazy_host_window_indices
    from ml_pipeline.train_cnn_bilstm import CIC7_CLASS_NAMES, compute_eval_metrics

    t0_all = time.perf_counter()
    if not classifier.is_loaded:
        classifier.load()
    if not stage2_runtime.is_loaded:
        stage2_runtime.load()

    class_order = stage2_runtime.class_order
    feature_order = stage2_runtime.feature_order
    cfg = stage2_runtime._config
    n_flows = len(y_true)

    # ── OFFLINE BASELINE ON SLICE ALONE ───────────────────────────────────────
    X_scaled = (
        (raw_features.astype(np.float64) - stage2_runtime._mean_f64)
        / stage2_runtime._std_f64
    ).astype(np.float32)
    slice_df = pd.DataFrame({
        "Source IP": [str(ip) for ip in source_ips],
        "_block_key": ["replay::0"] * n_flows,
        "label_int": np.asarray(y_true, dtype=np.int64),
    })
    win_idx, labels_np = build_lazy_host_window_indices(slice_df, window_size=stage2_runtime.window_size)
    ds_offline = LazyHostSequenceDataset(X_scaled, win_idx, labels_np)

    p_rf_off = _offline_rf_probs(classifier, raw_features, class_order)
    p_cnn_off = _offline_cnn_probs(stage2_runtime._session, ds_offline)

    p1_accept = [class_order.index(c) for c in cfg["policy1"]["rf_accept_classes"]]
    p1_thresh = float(cfg["policy1"]["threshold"])
    p2_accept = [int(i) for i in cfg["policy2"]["routed_class_indices"]]
    p2_thresh = float(cfg["policy2"]["threshold"])

    off_rf_idx = np.argmax(p_rf_off, axis=1)
    off_p1_idx, off_p1_probs, off_p1_need_cnn, _ = cascade_policy_predict(
        p_rf_off, p_cnn_off, threshold=p1_thresh, rf_accept_classes=p1_accept
    )
    off_p2_idx, off_p2_probs, off_p2_need_cnn, _ = cascade_policy_predict(
        p_rf_off, p_cnn_off, threshold=p2_thresh, rf_accept_classes=p2_accept
    )
    off_preds_idx = {
        "rf_only": off_rf_idx,
        "policy1": off_p1_idx,
        "policy2": off_p2_idx,
    }

    inmem_channels = {"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}}
    allow_contain = ["DOS_DDOS", "BRUTEFORCE"]

    def _fresh_tenant(slug: str, name: str) -> Tenant:
        Tenant.objects.filter(slug=slug).delete()
        return Tenant.objects.create(name=name, slug=slug)

    def _feed_events(tenant_obj: Tenant) -> List[NetworkEvent]:
        events: List[NetworkEvent] = []
        for i in range(n_flows):
            raw_dict = {col: float(raw_features[i, j]) for j, col in enumerate(feature_order)}
            ev = NetworkEvent.objects.create(
                tenant=tenant_obj,
                source_ip=str(source_ips[i]),
                destination_ip="10.0.0.20",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data=raw_dict,
                log_hash=f"replay-{tenant_obj.slug}-{i}",
                event_source=NetworkEvent.Source.SURICATA,
            )
            classify_network_event(str(ev.id))
            events.append(ev)
        return events

    # ── LIVE PASS 1: STAGE2_MODE=shadow ───────────────────────────────────────
    shadow_tenant = _fresh_tenant("replay-shadow-tenant", "Replay Shadow Tenant")
    stage2_runtime._buffer = HostWindowBuffer(
        max_history=max(1, stage2_runtime.window_size - 1), redis_url=""
    )
    with override_settings(
        STAGE2_MODE="shadow",
        STAGE2_POLICY="policy1",
        CHANNEL_LAYERS=inmem_channels,
        CELERY_TASK_ALWAYS_EAGER=True,
        AUTO_CONTAIN_CLASSES=allow_contain,
    ), patch.dict(os.environ, {"STAGE2_MODE": "shadow", "STAGE2_POLICY": "policy1"}):
        shadow_events = _feed_events(shadow_tenant)

    logs_by_ev = {
        log.network_event_id: log
        for log in MLInferenceLog.objects.filter(network_event__tenant=shadow_tenant)
    }

    policy_parity: Dict[str, Any] = {}
    cnn_prob_max_diff = 0.0
    cnn_prob_checked = 0
    skew_flagged = False

    off_probs_map = {
        "rf_only": p_rf_off,
        "policy1": off_p1_probs,
        "policy2": off_p2_probs,
    }
    for pname in ("rf_only", "policy1", "policy2"):
        mismatches: List[int] = []
        max_conf_diff = 0.0
        for i, ev in enumerate(shadow_events):
            s2 = logs_by_ev[ev.id].stage2
            live_entry = s2[pname]
            exp_lbl = class_order[int(off_preds_idx[pname][i])]
            if live_entry["label"] != exp_lbl:
                mismatches.append(i)
            exp_conf = float(np.max(off_probs_map[pname][i]))
            diff_c = abs(float(live_entry["confidence"]) - exp_conf)
            if diff_c > max_conf_diff:
                max_conf_diff = diff_c
            if pname == "policy1" and "cnn_probs" in s2:
                live_cnn = np.asarray(s2["cnn_probs"], dtype=np.float32)
                d_vec = float(np.max(np.abs(live_cnn - p_cnn_off[i])))
                if d_vec > cnn_prob_max_diff:
                    cnn_prob_max_diff = d_vec
                cnn_prob_checked += 1

        agree_rate = (n_flows - len(mismatches)) / float(n_flows) if n_flows > 0 else 1.0
        policy_skew = (agree_rate < 1.0) or (max_conf_diff >= 1e-5)
        if policy_skew:
            skew_flagged = True
        policy_parity[pname] = {
            "agreement_rate": round(agree_rate, 6),
            "matches": n_flows - len(mismatches),
            "total": n_flows,
            "first_5_mismatches": mismatches[:5],
            "max_conf_abs_diff": float(max_conf_diff),
        }

    if cnn_prob_max_diff >= 1e-5:
        skew_flagged = True

    # ── LIVE PASS 2: STAGE2_MODE=active, STAGE2_POLICY=policy1 ────────────────
    active_tenant = _fresh_tenant("replay-active-tenant", "Replay Active Tenant")
    Playbook.objects.create(
        tenant=active_tenant,
        name="Replay Auto HIGH",
        trigger_mode=Playbook.TriggerMode.AUTO,
        trigger_severity=Alert.Severity.HIGH,
        commands=["echo DROP {ip}"],
        is_active=True,
    )
    Playbook.objects.create(
        tenant=active_tenant,
        name="Replay Auto CRITICAL",
        trigger_mode=Playbook.TriggerMode.AUTO,
        trigger_severity=Alert.Severity.CRITICAL,
        commands=["echo DROP {ip}"],
        is_active=True,
    )
    stage2_runtime._buffer = HostWindowBuffer(
        max_history=max(1, stage2_runtime.window_size - 1), redis_url=""
    )
    with override_settings(
        STAGE2_MODE="active",
        STAGE2_POLICY="policy1",
        CHANNEL_LAYERS=inmem_channels,
        CELERY_TASK_ALWAYS_EAGER=True,
        AUTO_CONTAIN_CLASSES=allow_contain,
    ), patch.dict(os.environ, {"STAGE2_MODE": "active", "STAGE2_POLICY": "policy1"}):
        active_events = _feed_events(active_tenant)

    active_ev_map = {
        ev.id: ev for ev in NetworkEvent.objects.filter(tenant=active_tenant)
    }
    active_mismatches: List[int] = []
    for i, ev_ref in enumerate(active_events):
        ev_live = active_ev_map[ev_ref.id]
        exp_lbl = class_order[int(off_p1_idx[i])]
        if ev_live.ml_classification != exp_lbl:
            active_mismatches.append(i)

    alerts_qs = Alert.objects.filter(tenant=active_tenant)
    execs_qs = PlaybookExecution.objects.filter(playbook__tenant=active_tenant).select_related("alert")
    allow_set = set(_get_auto_contain_classes())

    alerts_total = alerts_qs.count()
    alerts_gated = alerts_qs.filter(playbook_gated=True).count()
    alerts_ungated = alerts_qs.filter(playbook_gated=False).count()
    playbooks_triggered = execs_qs.count()

    gate_violations = 0
    for al in alerts_qs.only("severity", "ml_confidence", "attack_type", "playbook_gated"):
        should_allow = (
            al.ml_confidence is not None
            and al.ml_confidence >= AUTO_PLAYBOOK_MIN_CONFIDENCE
            and al.severity in AUTO_PLAYBOOK_MIN_SEVERITIES
            and al.attack_type in allow_set
        )
        if al.playbook_gated == should_allow:
            gate_violations += 1

    outside_allowlist = 0
    on_unscored = 0
    for ex in execs_qs:
        if ex.alert is None or ex.alert.attack_type == Alert.AttackType.UNSCORED:
            on_unscored += 1
        elif ex.alert.attack_type not in allow_set:
            outside_allowlist += 1

    active_summary = {
        "total_flows": n_flows,
        "policy1_label_matches": n_flows - len(active_mismatches),
        "first_5_mismatches": active_mismatches[:5],
        "alerts_created": alerts_total,
        "alerts_gated": alerts_gated,
        "alerts_ungated": alerts_ungated,
        "playbooks_triggered": playbooks_triggered,
        "gate_or_severity_violations": gate_violations,
        "containment_outside_allowlist": outside_allowlist,
        "containment_on_unscored": on_unscored,
    }

    # ── TASK 4: INFORMATIONAL SLICE METRICS & MARKDOWN ────────────────────────
    slice_metrics = {
        pname: compute_eval_metrics(y_true, off_preds_idx[pname], class_names=CIC7_CLASS_NAMES)
        for pname in ("rf_only", "policy1", "policy2")
    }

    if cleanup:
        Tenant.objects.filter(slug__in=["replay-shadow-tenant", "replay-active-tenant"]).delete()

    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_root = output_dir or (REPO_ROOT / "ml_pipeline" / "results")
    out_root.mkdir(parents=True, exist_ok=True)
    md_path = out_root / f"replay_{ts_tag}.md"

    s_meta = slice_meta or {"start_idx": 0, "end_idx": n_flows, "non_benign_count": int(np.sum(y_true != 0))}
    md_lines = [
        f"# Stage-2 Live vs Offline Replay `{ts_tag}`",
        f"- **Slice:** `{n_flows:,}` contiguous flows (`[{s_meta['start_idx']}:{s_meta['end_idx']}]`, non-benign: `{s_meta['non_benign_count']:,}`) | **Time:** `{round(time.perf_counter() - t0_all, 2)}s`",
        f"- **Train-Serve Skew Flag:** `{'POSSIBLE SKEW' if skew_flagged else 'NONE (OK)'}` | **CNN Prob Max Abs Diff (`n={cnn_prob_checked}`):** `{cnn_prob_max_diff:.3e}` (`< 1e-5`: `{cnn_prob_max_diff < 1e-5}`)",
        "",
        "## Task 2: Shadow Mode Exactness vs Offline (`STAGE2_MODE=shadow`)",
        "| Policy | Agreement Rate | Matches / Total | Max Conf Abs Diff | First 5 Mismatches |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ]
    for pname in ("rf_only", "policy1", "policy2"):
        p = policy_parity[pname]
        md_lines.append(
            f"| `{pname}` | {p['agreement_rate']*100:.4f}% | {p['matches']:,} / {p['total']:,} | {p['max_conf_abs_diff']:.3e} | `{p['first_5_mismatches']}` |"
        )

    md_lines.extend([
        "",
        "## Task 3: Active Mode Enforcement Counts (`STAGE2_MODE=active`, `STAGE2_POLICY=policy1`)",
        f"- Final Policy-1 Label Matches: `{active_summary['policy1_label_matches']:,} / {active_summary['total_flows']:,}` (mismatches: `{active_summary['first_5_mismatches']}`)",
        f"- Alerts Created: `{active_summary['alerts_created']:,}` (ungated: `{active_summary['alerts_ungated']:,}`, gated: `{active_summary['alerts_gated']:,}`)",
        f"- Auto-Containments Triggered: `{active_summary['playbooks_triggered']:,}` | Violations (gate/severity: `{gate_violations}`, outside allowlist: `{outside_allowlist}`, UNSCORED: `{on_unscored}`)",
        "",
        "## Task 4: Informational, Slice Only (Contiguous Slice Metrics — Not Full Test Distribution)",
        "| Policy | Macro-F1 (sup>=50) | Macro-F1 (sup>0) | FPR / 100k Benign |",
        "| :--- | :---: | :---: | :---: |",
    ])
    for pname in ("rf_only", "policy1", "policy2"):
        sm = slice_metrics[pname]
        md_lines.append(
            f"| `{pname}` | {sm['macro_f1_support_ge_50']:.4f} | {sm['macro_f1_all_supported']:.4f} | {sm['fpr_per_100k_benign']:.2f} |"
        )
    md_lines.extend([
        "",
        "| Class (Informational, Slice Only) | Support | `rf_only` F1 | `policy1` F1 | `policy2` F1 |",
        "| :--- | ---: | :---: | :---: | :---: |",
    ])
    for cname in CIC7_CLASS_NAMES:
        sup = slice_metrics["rf_only"]["per_class"][cname]["support"]
        f1s = [f"{slice_metrics[p]['per_class'][cname]['f1']:.4f}" for p in ("rf_only", "policy1", "policy2")]
        md_lines.append(f"| {cname} | {sup:,} | {' | '.join(f1s)} |")

    md_text = "\n".join(md_lines) + "\n"
    md_path.write_text(md_text, encoding="utf-8")

    return {
        "slice_meta": s_meta,
        "skew_flagged": skew_flagged,
        "cnn_prob_max_abs_diff": float(cnn_prob_max_diff),
        "cnn_prob_checked": cnn_prob_checked,
        "policy_parity": policy_parity,
        "active_summary": active_summary,
        "slice_metrics": slice_metrics,
        "md_path": str(md_path),
        "markdown": md_text,
    }


class Command(BaseCommand):
    help = "Replay N held-out TrafficLabelling test flows through the live Django pipeline vs offline Stage 2."

    def add_arguments(self, parser):
        parser.add_argument("--data-dir", default="ml_pipeline/data/MachineLearningCVE/TrafficLabelling")
        parser.add_argument("--slice-size", type=int, default=30000)
        parser.add_argument("--output-dir", default=None)
        parser.add_argument("--keep-data", action="store_true")

    def handle(self, *args, **options):
        _ensure_local_db()
        from django.test.utils import setup_databases, setup_test_environment, teardown_databases
        from ml_pipeline.seq_data import prepare_sequence_datasets

        data_dir = Path(options["data_dir"])
        if not data_dir.is_absolute():
            data_dir = REPO_ROOT / data_dir

        prep = prepare_sequence_datasets(
            data_dir=str(data_dir),
            window_size=10,
            subsample_frac=1.0,
            seed=43,
            use_smote=False,
            return_test_meta=True,
        )
        test_raw = prep["test_raw_features"]
        test_ips = prep["test_source_ips"]
        test_y = prep["test_ds"].labels

        s_idx, e_idx, atk_cnt = select_densest_attack_slice(test_y, options["slice_size"])
        out_dir = Path(options["output_dir"]) if options["output_dir"] else None

        # Isolate inside Django's local test DB so persistent non-test DBs are never migrated or modified
        setup_test_environment()
        old_cfg = setup_databases(verbosity=0, interactive=False)
        try:
            res = run_replay_on_slice(
                raw_features=test_raw[s_idx:e_idx],
                source_ips=test_ips[s_idx:e_idx],
                y_true=test_y[s_idx:e_idx],
                slice_meta={
                    "start_idx": s_idx,
                    "end_idx": e_idx,
                    "non_benign_count": atk_cnt,
                    "total_test_rows": len(test_y),
                },
                output_dir=out_dir,
                cleanup=not options["keep_data"],
            )
        finally:
            teardown_databases(old_cfg, verbosity=0)
        self.stdout.write(res["markdown"])
        self.stdout.write(self.style.SUCCESS(f"Saved replay report: {res['md_path']}"))
