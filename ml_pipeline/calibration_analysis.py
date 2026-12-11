"""
Calibration & Gate Analysis for CyberShield Suricata16 Random Forest (CIC-IDS2017 TrafficLabelling).

Reuses loading, timestamp parsing/cleaning, chronological splitting, duplicate removal,
capped SMOTE, and n_jobs=1 latency helpers from eval_harness.py without duplication.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

try:
    from sklearn.frozen import FrozenEstimator
except ImportError:  # pragma: no cover - sklearn < 1.6 fallback
    FrozenEstimator = None  # type: ignore

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from eval_harness import (  # noqa: E402
    CIC7_CLASS_NAMES,
    CIC_RAW_HEADER_ALIASES,
    REPO_ROOT,
    apply_capped_smote,
    clean_day_dataframe,
    count_and_remove_cross_split_duplicates,
    derive_feature_sets,
    measure_latency_njobs1,
    split_day_k_chunks,
)

MODEL_BIN_DIR = REPO_ROOT / "backend" / "detection" / "core_ml" / "model_bin"
CIC7_MANIFEST_CLASSES = [
    "BENIGN",
    "DOS_DDOS",
    "PORTSCAN",
    "BRUTEFORCE",
    "WEBATTACK",
    "BOT",
    "INFILTRATION",
]
GATE_THRESHOLDS = (0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95, 0.99)


def _read_csv_safe(csv_file: Path) -> pd.DataFrame:
    try:
        return pd.read_csv(csv_file, low_memory=False)
    except UnicodeDecodeError:
        return pd.read_csv(csv_file, low_memory=False, encoding="cp1252")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def build_three_way_splits(
    day_dataframes: Sequence[Tuple[str, pd.DataFrame]],
    feature_cols: Sequence[str],
    taxonomy: str = "cic7",
    k_test: int = 10,
    test_chunks: int = 2,
    k_cal: int = 8,
    cal_chunks: int = 2,
    gap_rows: int = 100,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """
    Chronologically clean and split day dataframes into 3 disjoint sets:
      - train_fit (~60%): used for scaler fit + SMOTE + RF fit
      - train_cal (~20%): natural class mix held-out calibration fold
      - test      (~20%): natural class mix final held-out evaluation fold
    """
    fit_frames: List[pd.DataFrame] = []
    cal_frames: List[pd.DataFrame] = []
    test_frames: List[pd.DataFrame] = []
    day_stats: List[Dict[str, Any]] = []

    for fname, raw_df in day_dataframes:
        clean_df, st = clean_day_dataframe(
            raw_df, feature_cols, taxonomy=taxonomy, file_name=fname
        )
        day_train, day_test, test_meta = split_day_k_chunks(
            clean_df, k_chunks=k_test, gap_rows=gap_rows, test_chunks=test_chunks
        )
        day_fit, day_cal, cal_meta = split_day_k_chunks(
            day_train, k_chunks=k_cal, gap_rows=gap_rows, test_chunks=cal_chunks
        )
        fit_frames.append(day_fit)
        cal_frames.append(day_cal)
        test_frames.append(day_test)
        day_stats.append({**st, "test_meta": test_meta, "cal_meta": cal_meta})

    full_fit = pd.concat(fit_frames, ignore_index=True)
    full_cal = pd.concat(cal_frames, ignore_index=True)
    full_test = pd.concat(test_frames, ignore_index=True)

    full_fit.drop_duplicates(subset=list(feature_cols), keep="first", inplace=True)
    full_fit.reset_index(drop=True, inplace=True)
    full_cal.drop_duplicates(subset=list(feature_cols), keep="first", inplace=True)
    full_cal.reset_index(drop=True, inplace=True)
    full_test.drop_duplicates(subset=list(feature_cols), keep="first", inplace=True)
    full_test.reset_index(drop=True, inplace=True)

    full_cal, rm_fit_cal = count_and_remove_cross_split_duplicates(full_fit, full_cal, feature_cols)
    full_test, rm_fit_test = count_and_remove_cross_split_duplicates(full_fit, full_test, feature_cols)
    full_test, rm_cal_test = count_and_remove_cross_split_duplicates(full_cal, full_test, feature_cols)

    _, ov_fc = count_and_remove_cross_split_duplicates(full_fit, full_cal, feature_cols)
    _, ov_ft = count_and_remove_cross_split_duplicates(full_fit, full_test, feature_cols)
    _, ov_ct = count_and_remove_cross_split_duplicates(full_cal, full_test, feature_cols)
    if ov_fc or ov_ft or ov_ct:
        raise RuntimeError(f"Non-zero split overlap detected: fit-cal={ov_fc}, fit-test={ov_ft}, cal-test={ov_ct}")

    split_info = {
        "rows_fit": int(len(full_fit)),
        "rows_cal": int(len(full_cal)),
        "rows_test": int(len(full_test)),
        "removed_cross_dups": {
            "fit_cal": rm_fit_cal,
            "fit_test": rm_fit_test,
            "cal_test": rm_cal_test,
        },
        "overlap_verified": {"fit_cal": ov_fc, "fit_test": ov_ft, "cal_test": ov_ct},
        "day_stats": day_stats,
    }
    return full_fit, full_cal, full_test, split_info


def calibrate_prefit(
    clf: RandomForestClassifier,
    X_cal_s: np.ndarray,
    y_cal: np.ndarray,
    method: str,
) -> CalibratedClassifierCV:
    """Calibrate an already-fitted RF on X_cal_s using sklearn's installed prefit mechanism."""
    orig_jobs = getattr(clf, "n_jobs", 1)
    clf.n_jobs = 1  # Keep serialized estimator single-threaded for fast in-app single-row inference
    try:
        if FrozenEstimator is not None:
            idx = np.arange(len(X_cal_s))
            cal = CalibratedClassifierCV(
                FrozenEstimator(clf),
                method=method,
                cv=[(idx, idx)],
            )
        else:  # pragma: no cover
            cal = CalibratedClassifierCV(clf, method=method, cv="prefit")
        cal.fit(X_cal_s, y_cal)
        return cal
    except Exception:
        clf.n_jobs = orig_jobs
        raise


def _align_proba(model: Any, X_s: np.ndarray, n_classes: int) -> np.ndarray:
    raw = model.predict_proba(X_s)
    classes = getattr(model, "classes_", None)
    if classes is None or (len(classes) == n_classes and list(classes) == list(range(n_classes))):
        return raw
    aligned = np.zeros((len(X_s), n_classes), dtype=np.float64)
    for col_idx, cls_id in enumerate(classes):
        if 0 <= int(cls_id) < n_classes:
            aligned[:, int(cls_id)] = raw[:, col_idx]
    return aligned


def compute_ece_and_reliability(
    y_true: np.ndarray,
    proba: np.ndarray,
    n_bins: int = 10,
    classes: Optional[Sequence[int]] = None,
) -> Tuple[float, List[Dict[str, Any]]]:
    """Compute top-label ECE (n_bins) and per-bin reliability statistics."""
    cls_ids = np.arange(proba.shape[1]) if classes is None else np.asarray(classes)
    conf = np.max(proba, axis=1)
    preds = cls_ids[np.argmax(proba, axis=1)]
    correct = (preds == y_true).astype(np.float64)
    n = len(y_true)

    bins: List[Dict[str, Any]] = []
    ece = 0.0
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    for b in range(n_bins):
        lo, hi = float(edges[b]), float(edges[b + 1])
        if b == n_bins - 1:
            mask = (conf >= lo) & (conf <= hi)
        else:
            mask = (conf >= lo) & (conf < hi)
        cnt = int(mask.sum())
        label = f"[{lo:.1f}, {hi:.1f}" + ("]" if b == n_bins - 1 else ")")
        if cnt == 0:
            bins.append({"bin": label, "count": 0, "mean_confidence": None, "accuracy": None})
        else:
            mean_c = float(conf[mask].mean())
            acc = float(correct[mask].mean())
            ece += (cnt / n) * abs(acc - mean_c)
            bins.append({
                "bin": label,
                "count": cnt,
                "mean_confidence": round(mean_c, 6),
                "accuracy": round(acc, 6),
            })
    return round(float(ece), 6), bins


def compute_multiclass_brier(
    y_true: np.ndarray,
    proba: np.ndarray,
    classes: Optional[Sequence[int]] = None,
) -> float:
    """Compute multiclass Brier score: mean_i sum_c (p_{i,c} - 1[y_i == c])^2."""
    cls_ids = np.arange(proba.shape[1]) if classes is None else np.asarray(classes)
    y_oh = (y_true[:, None] == cls_ids[None, :]).astype(np.float64)
    return round(float(np.mean(np.sum((proba - y_oh) ** 2, axis=1))), 6)


def analyze_confidence_gate(
    y_true: np.ndarray,
    proba: np.ndarray,
    class_names: Sequence[str] = tuple(CIC7_MANIFEST_CLASSES),
    thresholds: Sequence[float] = GATE_THRESHOLDS,
) -> List[Dict[str, Any]]:
    """Evaluate per-class coverage, precision above threshold, and benign FP per 100k benign flows."""
    preds = np.argmax(proba, axis=1)
    conf = np.max(proba, axis=1)
    benign_total = int(np.sum(y_true == 0))
    reports: List[Dict[str, Any]] = []

    for thr in thresholds:
        active = conf >= thr
        benign_fp = int(np.sum((y_true == 0) & (preds != 0) & active))
        fp_per_100k = round((benign_fp / benign_total) * 100000.0, 2) if benign_total > 0 else 0.0
        per_cls: Dict[str, Dict[str, Any]] = {}
        for idx, cname in enumerate(class_names):
            sup = int(np.sum(y_true == idx))
            pred_cnt = int(np.sum((preds == idx) & active))
            tp_cnt = int(np.sum((y_true == idx) & (preds == idx) & active))
            per_cls[cname] = {
                "support": sup,
                "pred_above_threshold": pred_cnt,
                "tp_above_threshold": tp_cnt,
                "coverage": round(tp_cnt / sup, 6) if sup > 0 else 0.0,
                "precision": round(tp_cnt / pred_cnt, 6) if pred_cnt > 0 else None,
            }
        reports.append({
            "threshold": round(float(thr), 2),
            "benign_total": benign_total,
            "benign_wrongly_flagged": benign_fp,
            "benign_wrongly_flagged_per_100k": fp_per_100k,
            "per_class": per_cls,
        })
    return reports


def suggest_auto_contain_classes(
    gate_report_at_85: Dict[str, Any],
    min_precision: float = 0.99,
    min_support: int = 200,
) -> List[str]:
    """Return attack classes meeting precision >= min_precision at 0.85 and test support >= min_support."""
    suggested: List[str] = []
    for cname, stats in gate_report_at_85["per_class"].items():
        if cname == "BENIGN":
            continue
        prec = stats.get("precision")
        sup = stats.get("support", 0)
        if prec is not None and prec >= min_precision and sup >= min_support:
            suggested.append(cname)
    return suggested


def run_calibration_analysis(
    data_dir: str,
    seed: int = 42,
    n_estimators: int = 50,
    max_depth: int = 20,
    smote_cap: int = 15000,
    save_artifacts: bool = True,
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    data_path = Path(data_dir)
    if not data_path.exists():
        raise FileNotFoundError(f"--data-dir does not exist: {data_path}")
    csv_files = sorted(data_path.glob("*.csv")) if data_path.is_dir() else [data_path]
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found under {data_path}")

    derived = derive_feature_sets()
    raw_cols = derived["suricata16"]
    canonical_features = [CIC_RAW_HEADER_ALIASES[col] for col in raw_cols]

    day_frames = [(f.name, _read_csv_safe(f)) for f in csv_files]
    full_fit, full_cal, full_test, split_info = build_three_way_splits(
        day_frames, raw_cols, taxonomy="cic7", k_test=10, test_chunks=2, k_cal=8, cal_chunks=2, gap_rows=100
    )

    X_fit = full_fit[raw_cols].values.astype(np.float32)
    y_fit = full_fit["label_int"].values
    X_cal = full_cal[raw_cols].values.astype(np.float32)
    y_cal = full_cal["label_int"].values
    X_test = full_test[raw_cols].values.astype(np.float32)
    y_test = full_test["label_int"].values

    scaler = StandardScaler()
    X_fit_s = scaler.fit_transform(X_fit)
    X_cal_s = scaler.transform(X_cal)
    X_test_s = scaler.transform(X_test)

    X_fit_sm, y_fit_sm, smote_impl = apply_capped_smote(
        X_fit_s, y_fit, cap_per_class=smote_cap, random_state=seed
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
    t0 = time.perf_counter()
    clf.fit(X_fit_sm, y_fit_sm)
    train_s = round(time.perf_counter() - t0, 2)

    cal_sigmoid = calibrate_prefit(clf, X_cal_s, y_cal, method="sigmoid")
    cal_isotonic = calibrate_prefit(clf, X_cal_s, y_cal, method="isotonic")

    n_classes = len(CIC7_MANIFEST_CLASSES)
    candidates = {
        "uncalibrated": clf,
        "isotonic": cal_isotonic,
        "sigmoid": cal_sigmoid,
    }
    calibration_metrics: Dict[str, Any] = {}
    probs_by_method: Dict[str, np.ndarray] = {}

    for name, mdl in candidates.items():
        if hasattr(mdl, "n_jobs"):
            mdl.n_jobs = 1
        proba = _align_proba(mdl, X_test_s, n_classes)
        probs_by_method[name] = proba
        ece, rel_bins = compute_ece_and_reliability(y_test, proba, n_bins=10)
        brier = compute_multiclass_brier(y_test, proba)
        calibration_metrics[name] = {
            "ece": ece,
            "brier_score": brier,
            "reliability_bins": rel_bins,
        }

    best_method = min(
        ("isotonic", "sigmoid"),
        key=lambda m: (calibration_metrics[m]["ece"], calibration_metrics[m]["brier_score"]),
    )
    best_model = candidates[best_method]
    best_proba = probs_by_method[best_method]
    gate_reports = analyze_confidence_gate(y_test, best_proba, class_names=CIC7_MANIFEST_CLASSES)
    gate_85 = next(r for r in gate_reports if r["threshold"] == 0.85)
    suggested_classes = suggest_auto_contain_classes(gate_85, min_precision=0.99, min_support=200)

    uncal_gate_reports = analyze_confidence_gate(
        y_test, probs_by_method["uncalibrated"], class_names=CIC7_MANIFEST_CLASSES
    )

    artifacts_info: Dict[str, Any] = {}
    if save_artifacts:
        MODEL_BIN_DIR.mkdir(parents=True, exist_ok=True)
        model_path = MODEL_BIN_DIR / "suricata16_cal_rf_model.pkl"
        scaler_path = MODEL_BIN_DIR / "suricata16_cal_scaler.pkl"
        manifest_path = MODEL_BIN_DIR / "suricata16_cal_manifest.json"
        joblib.dump(best_model, model_path)
        joblib.dump(scaler, scaler_path)
        model_sha = _sha256_file(model_path)
        scaler_sha = _sha256_file(scaler_path)
        manifest = {
            "version": f"v3.1-suricata16-{best_method}",
            "dataset": "CIC-IDS2017",
            "taxonomy": "cic7",
            "training_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "n_estimators": n_estimators,
            "calibration_method": best_method,
            "ece_before": calibration_metrics["uncalibrated"]["ece"],
            "ece_after": calibration_metrics[best_method]["ece"],
            "brier_before": calibration_metrics["uncalibrated"]["brier_score"],
            "brier_after": calibration_metrics[best_method]["brier_score"],
            "model_file": model_path.name,
            "model_sha256": model_sha,
            "scaler_file": scaler_path.name,
            "scaler_sha256": scaler_sha,
            "benign_class": "BENIGN",
            "classes": list(CIC7_MANIFEST_CLASSES),
            "features": canonical_features,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        artifacts_info = {
            "manifest_path": str(manifest_path),
            "model_path": str(model_path),
            "scaler_path": str(scaler_path),
            "model_sha256": model_sha,
            "scaler_sha256": scaler_sha,
            "manifest": manifest,
        }

    cal_class_counts = {
        CIC7_MANIFEST_CLASSES[i]: {
            "fit": int(np.sum(y_fit == i)),
            "cal": int(np.sum(y_cal == i)),
            "test": int(np.sum(y_test == i)),
        }
        for i in range(n_classes)
    }

    run_id = datetime.now(timezone.utc).strftime("calibration_%Y%m%dT%H%M%SZ")
    results_root = Path(output_dir) if output_dir else (ML_DIR / "results")
    results_root.mkdir(parents=True, exist_ok=True)
    summary = {
        "run_id": run_id,
        "data_dir": str(data_path),
        "feature_set": "suricata16",
        "seed": seed,
        "smote_impl": smote_impl,
        "train_fit_seconds": train_s,
        "split_info": split_info,
        "class_counts": cal_class_counts,
        "calibration_metrics": calibration_metrics,
        "best_calibration_method": best_method,
        "gate_analysis": gate_reports,
        "uncalibrated_gate_analysis": uncal_gate_reports,
        "suggested_auto_contain_classes": suggested_classes,
        "artifacts": artifacts_info,
    }
    json_path = results_root / f"{run_id}.json"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    summary["json_path"] = str(json_path)
    return summary


def main():
    parser = argparse.ArgumentParser(description="Calibration and gate analysis on TrafficLabelling")
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--estimators", type=int, default=50)
    parser.add_argument("--depth", type=int, default=20)
    parser.add_argument("--smote-cap", type=int, default=15000)
    parser.add_argument("--no-save", action="store_true")
    parser.add_argument("--output-dir", default=None)
    args = parser.parse_args()

    res = run_calibration_analysis(
        data_dir=args.data_dir,
        seed=args.seed,
        n_estimators=args.estimators,
        max_depth=args.depth,
        smote_cap=args.smote_cap,
        save_artifacts=not args.no_save,
        output_dir=args.output_dir,
    )
    print(f"Best calibration method: {res['best_calibration_method']}")
    for m, stats in res["calibration_metrics"].items():
        print(f"  {m:13s} | ECE={stats['ece']:.6f} | Brier={stats['brier_score']:.6f}")
        for b in stats["reliability_bins"]:
            print(f"    bin={b['bin']:12s} n={b['count']:7d} conf={b['mean_confidence']} acc={b['accuracy']}")
    print("\nGate analysis (best calibrated model):")
    for row in res["gate_analysis"]:
        dos = row["per_class"]["DOS_DDOS"]
        bf = row["per_class"]["BRUTEFORCE"]
        print(
            f"  thr={row['threshold']:.2f} | benign_fp/100k={row['benign_wrongly_flagged_per_100k']:.2f} | "
            f"DOS_DDOS cov={dos['coverage']:.4f} prec={dos['precision']} | "
            f"BRUTEFORCE cov={bf['coverage']:.4f} prec={bf['precision']}"
        )
    print("\nGate @ 0.85 all classes:")
    g85 = next(r for r in res["gate_analysis"] if r["threshold"] == 0.85)
    for cname, st in g85["per_class"].items():
        print(f"  {cname:13s} sup={st['support']:6d} pred={st['pred_above_threshold']:6d} cov={st['coverage']:.4f} prec={st['precision']}")
    print(f"Suggested AUTO_CONTAIN_CLASSES: {','.join(res['suggested_auto_contain_classes'])}")
    print(f"Saved JSON: {res['json_path']}")


if __name__ == "__main__":
    main()
