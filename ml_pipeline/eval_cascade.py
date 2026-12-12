"""
Two-Stage Cascade & Late-Fusion Evaluation + Gate Analysis (Phase 2).

For seeds 42, 43, 44 on the identical TrafficLabelling split (reusing seq_data.py
and eval_harness.py), trains an in-harness Random Forest (50 trees) and loads
each seed's trained CNN-BiLSTM checkpoint, then compares on identical test flows:
  (A) RF alone (argmax)
  (B) CNN-BiLSTM alone (argmax)
  (C) Cascade policy 1: accept RF when pred in {BENIGN, DOS_DDOS, BRUTEFORCE}
      and p_max >= t (t chosen on VALIDATION from {0.80, 0.90, 0.95, 0.99}); else CNN
  (D) Late fusion: p = w*p_rf + (1-w)*p_cnn (w chosen on VALIDATION macro-F1)

Also reports Task 3 gate analysis (ECE, Brier, >= 0.85 precision, coverage,
benign false flags per 100k) for CNN-BiLSTM and best cascade.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import torch
from sklearn.ensemble import RandomForestClassifier

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from eval_harness import CIC7_CLASS_NAMES, apply_capped_smote  # noqa: E402
from seq_data import LazyHostSequenceDataset, prepare_sequence_datasets  # noqa: E402
from train_cnn_bilstm import CNNBiLSTM, compute_eval_metrics  # noqa: E402

# Indices in CIC7_CLASS_NAMES eligible for fast-path RF acceptance
DEFAULT_RF_ACCEPT_CLASSES = (0, 1, 3)  # Benign, DoS/DDoS, BruteForce
DEFAULT_CASCADE_THRESHOLDS = (0.80, 0.90, 0.95, 0.99)
DEFAULT_FUSION_WEIGHTS = tuple(round(i * 0.05, 2) for i in range(21))


def cascade_policy_predict(
    p_rf: np.ndarray,
    p_cnn: np.ndarray,
    threshold: float,
    rf_accept_classes: Sequence[int] = DEFAULT_RF_ACCEPT_CLASSES,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, float]:
    """
    Cascade Policy 1: accept RF prediction when RF predicts a class in
    `rf_accept_classes` with confidence >= `threshold`; otherwise defer to CNN.
    Returns (y_pred, selected_probs, need_cnn_mask, cnn_fraction).
    """
    if p_rf.shape != p_cnn.shape:
        raise ValueError(f"Shape mismatch: p_rf={p_rf.shape} vs p_cnn={p_cnn.shape}")
    n = len(p_rf)
    if n == 0:
        return (
            np.empty((0,), dtype=np.int64),
            np.empty_like(p_rf),
            np.empty((0,), dtype=bool),
            0.0,
        )
    rf_pred = np.argmax(p_rf, axis=1)
    rf_conf = np.max(p_rf, axis=1)
    accept_rf = np.isin(rf_pred, list(rf_accept_classes)) & (rf_conf >= float(threshold))
    need_cnn = ~accept_rf
    probs_out = np.where(accept_rf[:, None], p_rf, p_cnn)
    y_pred = np.argmax(probs_out, axis=1)
    cnn_fraction = float(np.mean(need_cnn))
    return y_pred, probs_out, need_cnn, cnn_fraction


def late_fusion_predict(
    p_rf: np.ndarray,
    p_cnn: np.ndarray,
    weight_rf: float,
) -> Tuple[np.ndarray, np.ndarray]:
    """Convex combination p = w * p_rf + (1 - w) * p_cnn."""
    if p_rf.shape != p_cnn.shape:
        raise ValueError(f"Shape mismatch: p_rf={p_rf.shape} vs p_cnn={p_cnn.shape}")
    w = float(weight_rf)
    probs = w * p_rf + (1.0 - w) * p_cnn
    y_pred = np.argmax(probs, axis=1)
    return y_pred, probs


def _score_macro_f1(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: Sequence[str],
    prefer_ge_50: bool = True,
) -> float:
    m = compute_eval_metrics(y_true, y_pred, class_names=class_names)
    if prefer_ge_50 and len(m["excluded_lt_50"]) < len(class_names):
        return float(m["macro_f1_support_ge_50"])
    return float(m["macro_f1_all_supported"])


def select_cascade_threshold(
    p_rf_val: np.ndarray,
    p_cnn_val: np.ndarray,
    y_val: np.ndarray,
    thresholds: Sequence[float] = DEFAULT_CASCADE_THRESHOLDS,
    rf_accept_classes: Sequence[int] = DEFAULT_RF_ACCEPT_CLASSES,
    class_names: Sequence[str] = tuple(CIC7_CLASS_NAMES),
) -> Tuple[float, List[Dict[str, Any]]]:
    """Select cascade confidence threshold t strictly on validation macro-F1 (tie-break: lower CNN frac)."""
    best_t = float(thresholds[0])
    best_key = (-1.0, -1.0)
    records: List[Dict[str, Any]] = []
    for t in thresholds:
        y_pred, _probs, _need_cnn, cnn_frac = cascade_policy_predict(
            p_rf_val, p_cnn_val, threshold=float(t), rf_accept_classes=rf_accept_classes
        )
        f1 = _score_macro_f1(y_val, y_pred, class_names=class_names)
        records.append({
            "threshold": float(t),
            "val_macro_f1": round(f1, 6),
            "val_cnn_fraction": round(cnn_frac, 6),
        })
        key = (f1, -cnn_frac)
        if key > best_key:
            best_key = key
            best_t = float(t)
    return best_t, records


def select_fusion_weight(
    p_rf_val: np.ndarray,
    p_cnn_val: np.ndarray,
    y_val: np.ndarray,
    weights: Sequence[float] = DEFAULT_FUSION_WEIGHTS,
    class_names: Sequence[str] = tuple(CIC7_CLASS_NAMES),
) -> Tuple[float, List[Dict[str, Any]]]:
    """Select late-fusion RF weight w strictly on validation macro-F1."""
    best_w = float(weights[0])
    best_f1 = -1.0
    records: List[Dict[str, Any]] = []
    for w in weights:
        y_pred, _probs = late_fusion_predict(p_rf_val, p_cnn_val, weight_rf=float(w))
        f1 = _score_macro_f1(y_val, y_pred, class_names=class_names)
        records.append({"weight_rf": float(w), "val_macro_f1": round(f1, 6)})
        if f1 > best_f1:
            best_f1 = f1
            best_w = float(w)
    return best_w, records


def compute_ece(probs: np.ndarray, y_true: np.ndarray, n_bins: int = 10) -> float:
    """Top-label Expected Calibration Error (ECE) over `n_bins` uniform confidence bins."""
    n = len(y_true)
    if n == 0:
        return 0.0
    conf = np.max(probs, axis=1)
    pred = np.argmax(probs, axis=1)
    acc = (pred == y_true).astype(np.float64)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for b in range(n_bins):
        lo, hi = edges[b], edges[b + 1]
        if b == 0:
            in_bin = (conf >= lo) & (conf <= hi)
        else:
            in_bin = (conf > lo) & (conf <= hi)
        cnt = int(np.sum(in_bin))
        if cnt == 0:
            continue
        ece += (cnt / n) * abs(float(np.mean(acc[in_bin])) - float(np.mean(conf[in_bin])))
    return float(ece)


def compute_brier_multiclass(probs: np.ndarray, y_true: np.ndarray, n_classes: int = 7) -> float:
    """Multiclass Brier score: mean over samples of sum_k (p_k - y_k)^2."""
    n = len(y_true)
    if n == 0:
        return 0.0
    onehot = np.eye(n_classes, dtype=np.float64)[y_true.astype(np.int64)]
    return float(np.mean(np.sum((probs.astype(np.float64) - onehot) ** 2, axis=1)))


def compute_gate_metrics(
    probs: np.ndarray,
    y_true: np.ndarray,
    class_names: Sequence[str] = tuple(CIC7_CLASS_NAMES),
    threshold: float = 0.85,
) -> Dict[str, Any]:
    """Compute ECE, Brier, and confidence >= threshold gate precision/coverage/benign false flags."""
    n_classes = len(class_names)
    pred = np.argmax(probs, axis=1)
    conf = np.max(probs, axis=1)
    above = conf >= float(threshold)

    benign_mask = y_true == 0
    benign_total = int(np.sum(benign_mask))
    benign_false_total = int(np.sum(benign_mask & (pred != 0) & above))
    benign_ff_100k = (
        round((benign_false_total / benign_total) * 100000.0, 2) if benign_total > 0 else 0.0
    )

    per_class: Dict[str, Any] = {}
    for c_idx, cname in enumerate(class_names):
        sup = int(np.sum(y_true == c_idx))
        pred_c_above = (pred == c_idx) & above
        n_pred_above = int(np.sum(pred_c_above))
        n_tp_above = int(np.sum(pred_c_above & (y_true == c_idx)))
        prec = (n_tp_above / n_pred_above) if n_pred_above > 0 else None
        cov = (n_tp_above / sup) if sup > 0 else None
        b_ff_cls = int(np.sum(benign_mask & pred_c_above)) if c_idx != 0 else 0
        b_ff_cls_100k = (
            round((b_ff_cls / benign_total) * 100000.0, 2) if (benign_total > 0 and c_idx != 0) else 0.0
        )
        per_class[cname] = {
            "support": sup,
            "pred_above_threshold": n_pred_above,
            "tp_above_threshold": n_tp_above,
            "precision": round(float(prec), 6) if prec is not None else None,
            "coverage": round(float(cov), 6) if cov is not None else None,
            "benign_false_flags": b_ff_cls,
            "benign_false_flags_per_100k": b_ff_cls_100k,
        }

    return {
        "threshold": float(threshold),
        "ece": round(compute_ece(probs, y_true, n_bins=10), 6),
        "brier": round(compute_brier_multiclass(probs, y_true, n_classes=n_classes), 6),
        "benign_total": benign_total,
        "benign_false_flags_above_thresh": benign_false_total,
        "benign_false_flags_per_100k": benign_ff_100k,
        "per_class": per_class,
    }


def estimate_mean_latency_ms(
    rf_ms: float,
    onnx_ms: float,
    cnn_fraction: float,
    uses_rf: bool = True,
) -> float:
    base = float(rf_ms) if uses_rf else 0.0
    return round(base + float(cnn_fraction) * float(onnx_ms), 4)


def _discover_cnn_checkpoint(results_dir: Path, seed: int) -> Dict[str, Any]:
    matches: List[Dict[str, Any]] = []
    for jp in sorted(results_dir.glob(f"cnn_bilstm_*_seed{seed}.json")):
        d = json.loads(jp.read_text(encoding="utf-8"))
        if float(d.get("subsample_frac", 0.0)) < 1.0:
            continue
        if d.get("use_class_weights", False):
            continue
        wp = Path(d.get("weights_path", ""))
        if not wp.is_absolute():
            wp = results_dir.parent.parent / wp
        if not wp.exists():
            wp = results_dir / "artifacts" / f"{d['run_id']}_seed{seed}.pt"
        if wp.exists():
            matches.append({"json": d, "weights_path": wp})
    if not matches:
        raise FileNotFoundError(f"No full SMOTE CNN-BiLSTM checkpoint found for seed={seed} in {results_dir}")
    matches.sort(key=lambda m: float(m["json"]["best_val_macro_f1"]), reverse=True)
    return matches[0]


@torch.no_grad()
def predict_cnn_probs(
    weights_path: Path,
    ds: LazyHostSequenceDataset,
    batch_size: int = 2048,
) -> np.ndarray:
    ckpt = torch.load(weights_path, map_location="cpu", weights_only=True)
    model = CNNBiLSTM(
        in_features=len(ckpt["feature_columns"]),
        num_classes=len(ckpt["class_names"]),
    )
    model.load_state_dict(ckpt["model_state_dict"])
    model.eval()

    n = len(ds)
    out: List[np.ndarray] = []
    for start in range(0, n, batch_size):
        idx = np.arange(start, min(start + batch_size, n))
        xb, mb, _yb = ds.get_batch(idx)
        logits = model(xb, mb)
        probs = torch.softmax(logits, dim=1).numpy().astype(np.float32, copy=False)
        out.append(probs)
    return np.vstack(out) if out else np.empty((0, len(ckpt["class_names"])), dtype=np.float32)


def measure_rf_single_latency_ms(
    clf: RandomForestClassifier,
    X_test_s: np.ndarray,
    runs: int = 500,
) -> Dict[str, float]:
    orig_jobs = clf.n_jobs
    clf.n_jobs = 1
    try:
        n = len(X_test_s)
        for _ in range(25):
            clf.predict_proba(X_test_s[:1])
        lat: List[float] = []
        for i in range(runs):
            row = X_test_s[i % n : (i % n) + 1]
            t0 = time.perf_counter()
            clf.predict_proba(row)
            lat.append((time.perf_counter() - t0) * 1000.0)
    finally:
        clf.n_jobs = orig_jobs
    ordered = sorted(lat)
    return {
        "single_p50_ms": round(float(statistics.median(ordered)), 4),
        "single_p95_ms": round(float(ordered[min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))]), 4),
        "single_mean_ms": round(float(statistics.mean(ordered)), 4),
    }


def _mean_std(vals: List[Optional[float]], digits: int = 4) -> Optional[Dict[str, float]]:
    clean = [float(v) for v in vals if v is not None]
    if not clean:
        return None
    m = float(statistics.mean(clean))
    s = float(statistics.stdev(clean)) if len(clean) > 1 else 0.0
    return {"mean": round(m, digits), "std": round(s, digits)}


def _format_markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# Stage-2 Cascade Evaluation `{summary['run_id']}`",
        f"- **Seeds:** `{summary['seeds']}` | **Test flows:** `{summary['test_flows']:,}` | **RF single mean/p50:** `{summary['latency_reference']['rf_mean_ms']:.3f} / {summary['latency_reference']['rf_p50_ms']:.3f} ms` | **ONNX single mean/p50:** `{summary['latency_reference']['onnx_mean_ms']:.3f} / {summary['latency_reference']['onnx_p50_ms']:.3f} ms`",
        "",
        "| Strategy | Macro-F1 (sup>=50) | FPR / 100k Benign | CNN Fraction | Est. Mean Latency (ms) |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for name in ("A_rf_alone", "B_cnn_alone", "C_cascade_policy1", "D_late_fusion"):
        st = summary["strategies"][name]
        lines.append(
            f"| `{st['label']}` | "
            f"{st['macro_f1']['mean']:.4f} +/- {st['macro_f1']['std']:.4f} | "
            f"{st['fpr_per_100k_benign']['mean']:.1f} +/- {st['fpr_per_100k_benign']['std']:.1f} | "
            f"{st['cnn_fraction']['mean']:.4f} +/- {st['cnn_fraction']['std']:.4f} | "
            f"{st['est_mean_latency_ms']['mean']:.4f} +/- {st['est_mean_latency_ms']['std']:.4f} |"
        )

    lines.append("")
    lines.append("## Per-Class Test F1 (Mean +/- Std over 3 Seeds)")
    lines.append("| Class | Support | (A) RF Alone | (B) CNN-BiLSTM | (C) Cascade Policy 1 | (D) Late Fusion |")
    lines.append("| :--- | ---: | :---: | :---: | :---: | :---: |")
    for cname in CIC7_CLASS_NAMES:
        sup = summary["strategies"]["A_rf_alone"]["per_class"][cname]["support"]
        cells = []
        for sname in ("A_rf_alone", "B_cnn_alone", "C_cascade_policy1", "D_late_fusion"):
            f1d = summary["strategies"][sname]["per_class"][cname]["f1"]
            cells.append(f"{f1d['mean']:.4f} +/- {f1d['std']:.4f}")
        lines.append(f"| {cname} | {sup:,} | {' | '.join(cells)} |")

    lines.append("")
    lines.append("## Task 3: Calibration & Confidence >= 0.85 Gate Analysis")
    best_cas_key = (
        "C_cascade_policy1"
        if summary["strategies"]["C_cascade_policy1"]["macro_f1"]["mean"]
        >= summary["strategies"]["D_late_fusion"]["macro_f1"]["mean"]
        else "D_late_fusion"
    )
    lines.append(f"- **Best Cascade (by Macro-F1):** `{summary['strategies'][best_cas_key]['label']}`")
    gate_keys = ["B_cnn_alone", best_cas_key]
    for k in ("C_cascade_policy1", "D_late_fusion"):
        if k not in gate_keys:
            gate_keys.append(k)
    for sname in gate_keys:
        g = summary["gate_analysis"][sname]
        lines.append(
            f"### `{g['label']}` — ECE: `{g['ece']['mean']:.4f} +/- {g['ece']['std']:.4f}`, "
            f"Brier: `{g['brier']['mean']:.4f} +/- {g['brier']['std']:.4f}`, "
            f"Benign FF >=0.85: `{g['benign_false_flags_per_100k']['mean']:.1f} / 100k`"
        )
        lines.append("| Class | Support | Precision >=0.85 | Coverage >=0.85 | Benign FF / 100k |")
        lines.append("| :--- | ---: | :---: | :---: | :---: |")
        for cname in CIC7_CLASS_NAMES:
            pc = g["per_class"][cname]
            p_str = (
                f"{pc['precision']['mean']:.4f} +/- {pc['precision']['std']:.4f}"
                if pc["precision"] is not None
                else "n/a"
            )
            c_str = (
                f"{pc['coverage']['mean']:.4f} +/- {pc['coverage']['std']:.4f}"
                if pc["coverage"] is not None
                else "n/a"
            )
            b_str = f"{pc['benign_false_flags_per_100k']['mean']:.1f}"
            lines.append(f"| {cname} | {pc['support']:,} | {p_str} | {c_str} | {b_str} |")
        lines.append("")
    return "\n".join(lines)


def run_cascade_evaluation(
    data_dir: str,
    seeds: Sequence[int] = (42, 43, 44),
    results_dir: str = "ml_pipeline/results",
    onnx_manifest: Optional[str] = None,
    threads: int = 4,
    smote_cap: int = 15000,
    n_estimators: int = 50,
    max_depth: int = 20,
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    torch.set_num_threads(max(1, int(threads)))
    res_dir = Path(results_dir)
    manifest_path = Path(onnx_manifest) if onnx_manifest else (res_dir / "artifacts" / "cnn_bilstm_onnx_manifest.json")
    if not manifest_path.exists():
        raise FileNotFoundError(f"ONNX manifest not found at {manifest_path}; run ml_pipeline/export_onnx.py first.")
    onnx_meta = json.loads(manifest_path.read_text(encoding="utf-8"))
    onnx_mean_ms = float(onnx_meta["latency_cpu"]["single_mean_ms"])
    onnx_p50_ms = float(onnx_meta["latency_cpu"]["single_p50_ms"])

    prep = prepare_sequence_datasets(
        data_dir=data_dir,
        window_size=int(onnx_meta.get("window_size", 10)),
        subsample_frac=1.0,
        seed=int(seeds[0]),
        use_smote=False,
    )
    X_train_s = prep["train_ds"].X_scaled
    y_train_all = prep["y_train_all"]
    val_ds: LazyHostSequenceDataset = prep["val_ds"]
    test_ds: LazyHostSequenceDataset = prep["test_ds"]
    X_val_s, y_val = val_ds.X_scaled, val_ds.labels
    X_test_s, y_test = test_ds.X_scaled, test_ds.labels
    class_names = list(CIC7_CLASS_NAMES)

    strategy_labels = {
        "A_rf_alone": "(A) RF Alone (argmax)",
        "B_cnn_alone": "(B) CNN-BiLSTM Alone",
        "C_cascade_policy1": "(C) Cascade Policy 1",
        "D_late_fusion": "(D) Late Fusion",
    }
    seed_results: List[Dict[str, Any]] = []
    rf_lat_bench: Optional[Dict[str, float]] = None

    for idx_s, seed in enumerate(seeds):
        seed = int(seed)
        ckpt_info = _discover_cnn_checkpoint(res_dir, seed)
        p_cnn_val = predict_cnn_probs(ckpt_info["weights_path"], val_ds)
        p_cnn_test = predict_cnn_probs(ckpt_info["weights_path"], test_ds)

        X_tr_sm, y_tr_sm, smote_impl = apply_capped_smote(
            X_train_s, y_train_all, cap_per_class=smote_cap, random_state=seed
        )
        clf = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            n_jobs=-1,
            random_state=seed,
            class_weight="balanced",
            min_samples_split=5,
            min_samples_leaf=2,
        )
        clf.fit(X_tr_sm, y_tr_sm)
        if idx_s == 0:
            rf_lat_bench = measure_rf_single_latency_ms(clf, X_test_s, runs=500)

        p_rf_val = clf.predict_proba(X_val_s).astype(np.float32, copy=False)
        p_rf_test = clf.predict_proba(X_test_s).astype(np.float32, copy=False)

        best_t, t_search = select_cascade_threshold(p_rf_val, p_cnn_val, y_val, class_names=class_names)
        best_w, w_search = select_fusion_weight(p_rf_val, p_cnn_val, y_val, class_names=class_names)

        # Test predictions
        y_rf_pred = np.argmax(p_rf_test, axis=1)
        y_cnn_pred = np.argmax(p_cnn_test, axis=1)
        y_cas_pred, p_cas_test, _need_cnn, cnn_frac_cas = cascade_policy_predict(
            p_rf_test, p_cnn_test, threshold=best_t
        )
        y_fus_pred, p_fus_test = late_fusion_predict(p_rf_test, p_cnn_test, weight_rf=best_w)

        assert rf_lat_bench is not None
        rf_mean_ms = rf_lat_bench["single_mean_ms"]

        strat_evals = {
            "A_rf_alone": {
                **compute_eval_metrics(y_test, y_rf_pred, class_names=class_names),
                "cnn_fraction": 0.0,
                "est_mean_latency_ms": estimate_mean_latency_ms(rf_mean_ms, onnx_mean_ms, 0.0, uses_rf=True),
                "gate": compute_gate_metrics(p_rf_test, y_test, class_names=class_names, threshold=0.85),
            },
            "B_cnn_alone": {
                **compute_eval_metrics(y_test, y_cnn_pred, class_names=class_names),
                "cnn_fraction": 1.0,
                "est_mean_latency_ms": estimate_mean_latency_ms(rf_mean_ms, onnx_mean_ms, 1.0, uses_rf=False),
                "gate": compute_gate_metrics(p_cnn_test, y_test, class_names=class_names, threshold=0.85),
            },
            "C_cascade_policy1": {
                **compute_eval_metrics(y_test, y_cas_pred, class_names=class_names),
                "cnn_fraction": round(cnn_frac_cas, 6),
                "selected_threshold": best_t,
                "est_mean_latency_ms": estimate_mean_latency_ms(rf_mean_ms, onnx_mean_ms, cnn_frac_cas, uses_rf=True),
                "gate": compute_gate_metrics(p_cas_test, y_test, class_names=class_names, threshold=0.85),
            },
            "D_late_fusion": {
                **compute_eval_metrics(y_test, y_fus_pred, class_names=class_names),
                "cnn_fraction": 1.0,
                "selected_weight_rf": best_w,
                "est_mean_latency_ms": estimate_mean_latency_ms(rf_mean_ms, onnx_mean_ms, 1.0, uses_rf=True),
                "gate": compute_gate_metrics(p_fus_test, y_test, class_names=class_names, threshold=0.85),
            },
        }
        seed_results.append({
            "seed": seed,
            "cnn_run_id": ckpt_info["json"]["run_id"],
            "smote_impl": smote_impl,
            "best_cascade_threshold": best_t,
            "cascade_val_search": t_search,
            "best_fusion_weight_rf": best_w,
            "fusion_val_search": w_search,
            "strategies": strat_evals,
        })

    strategies_agg: Dict[str, Any] = {}
    gate_agg: Dict[str, Any] = {}
    for sname, slabel in strategy_labels.items():
        per_cls_agg = {}
        for cname in class_names:
            per_cls_agg[cname] = {
                "support": seed_results[0]["strategies"][sname]["per_class"][cname]["support"],
                "f1": _mean_std([sr["strategies"][sname]["per_class"][cname]["f1"] for sr in seed_results]),
                "precision": _mean_std([sr["strategies"][sname]["per_class"][cname]["precision"] for sr in seed_results]),
                "recall": _mean_std([sr["strategies"][sname]["per_class"][cname]["recall"] for sr in seed_results]),
            }
        strategies_agg[sname] = {
            "label": slabel,
            "macro_f1": _mean_std([sr["strategies"][sname]["macro_f1"] for sr in seed_results]),
            "fpr_per_100k_benign": _mean_std(
                [sr["strategies"][sname]["fpr_per_100k_benign"] for sr in seed_results], digits=2
            ),
            "cnn_fraction": _mean_std([sr["strategies"][sname]["cnn_fraction"] for sr in seed_results], digits=6),
            "est_mean_latency_ms": _mean_std(
                [sr["strategies"][sname]["est_mean_latency_ms"] for sr in seed_results], digits=4
            ),
            "per_class": per_cls_agg,
        }

        g_per_cls = {}
        for cname in class_names:
            g_per_cls[cname] = {
                "support": seed_results[0]["strategies"][sname]["gate"]["per_class"][cname]["support"],
                "precision": _mean_std(
                    [sr["strategies"][sname]["gate"]["per_class"][cname]["precision"] for sr in seed_results]
                ),
                "coverage": _mean_std(
                    [sr["strategies"][sname]["gate"]["per_class"][cname]["coverage"] for sr in seed_results]
                ),
                "benign_false_flags_per_100k": _mean_std(
                    [sr["strategies"][sname]["gate"]["per_class"][cname]["benign_false_flags_per_100k"] for sr in seed_results],
                    digits=2,
                ),
            }
        gate_agg[sname] = {
            "label": slabel,
            "ece": _mean_std([sr["strategies"][sname]["gate"]["ece"] for sr in seed_results], digits=6),
            "brier": _mean_std([sr["strategies"][sname]["gate"]["brier"] for sr in seed_results], digits=6),
            "benign_false_flags_per_100k": _mean_std(
                [sr["strategies"][sname]["gate"]["benign_false_flags_per_100k"] for sr in seed_results], digits=2
            ),
            "per_class": g_per_cls,
        }

    run_id = datetime.now(timezone.utc).strftime("cascade_%Y%m%dT%H%M%SZ")
    out_root = Path(output_dir) if output_dir else res_dir
    out_root.mkdir(parents=True, exist_ok=True)
    assert rf_lat_bench is not None
    summary: Dict[str, Any] = {
        "run_id": run_id,
        "data_dir": str(data_dir),
        "seeds": [int(s) for s in seeds],
        "rf_hyperparams": {
            "n_estimators": n_estimators,
            "max_depth": max_depth,
            "class_weight": "balanced",
            "min_samples_split": 5,
            "min_samples_leaf": 2,
            "smote_cap": smote_cap,
        },
        "val_flows": int(len(y_val)),
        "test_flows": int(len(y_test)),
        "latency_reference": {
            "rf_mean_ms": rf_lat_bench["single_mean_ms"],
            "rf_p50_ms": rf_lat_bench["single_p50_ms"],
            "rf_p95_ms": rf_lat_bench["single_p95_ms"],
            "onnx_mean_ms": onnx_mean_ms,
            "onnx_p50_ms": onnx_p50_ms,
            "onnx_p95_ms": float(onnx_meta["latency_cpu"]["single_p95_ms"]),
        },
        "strategies": strategies_agg,
        "gate_analysis": gate_agg,
        "seed_runs": seed_results,
    }

    md_text = _format_markdown(summary)
    json_path = out_root / f"{run_id}.json"
    md_path = out_root / f"{run_id}.md"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    md_path.write_text(md_text, encoding="utf-8")
    summary["json_path"] = str(json_path)
    summary["md_path"] = str(md_path)
    summary["markdown_table"] = md_text
    return summary


def main():
    parser = argparse.ArgumentParser(description="Evaluate RF vs CNN-BiLSTM vs Cascade & Late Fusion across 3 seeds")
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--seeds", type=int, nargs="+", default=[42, 43, 44])
    parser.add_argument("--results-dir", default="ml_pipeline/results")
    parser.add_argument("--onnx-manifest", default=None)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--smote-cap", type=int, default=15000)
    parser.add_argument("--estimators", type=int, default=50)
    parser.add_argument("--depth", type=int, default=20)
    parser.add_argument("--output-dir", default=None)
    args = parser.parse_args()

    res = run_cascade_evaluation(
        data_dir=args.data_dir,
        seeds=args.seeds,
        results_dir=args.results_dir,
        onnx_manifest=args.onnx_manifest,
        threads=args.threads,
        smote_cap=args.smote_cap,
        n_estimators=args.estimators,
        max_depth=args.depth,
        output_dir=args.output_dir,
    )
    print(res["markdown_table"])
    print(f"Saved JSON: {res['json_path']}")
    print(f"Saved MD:   {res['md_path']}")


if __name__ == "__main__":
    main()
