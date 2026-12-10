"""
Reproducible ML Evaluation Harness (Phase 2).

Compares full CIC-IDS2017 20-feature RF ('cic20') vs Suricata-available 16-feature RF
('suricata16', derived dynamically from detection.tasks.extract_features_with_status)
on contiguous per-day temporal splits (70% train, 10% dropped gap, 20% test) with
training-fold-only capped SMOTE. Never overwrites live production model binaries.

Usage:
    python ml_pipeline/eval_harness.py --data-dir ml_pipeline/data/MachineLearningCVE --feature-set both
"""

import argparse
import json
import re
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from detection.core_ml.inference import CIC_FEATURE_COLUMNS, CIC_RAW_HEADER_ALIASES  # noqa: E402
from detection.tasks import extract_features_with_status  # noqa: E402

CLASS_NAMES = ["Normal", "DoS", "Probe", "R2L", "U2R"]

# Normalize dashed/encoding variants seen in CIC-IDS2017 MachineLearningCVE CSVs
CIC_LABEL_MAP = {
    "BENIGN": 0,
    "DOS SLOWLORIS": 1,
    "DOS SLOWHTTPTEST": 1,
    "DOS HULK": 1,
    "DOS GOLDENEYE": 1,
    "DDOS": 1,
    "HEARTBLEED": 1,
    "PORTSCAN": 2,
    "BOT": 2,
    "FTP-PATATOR": 3,
    "SSH-PATATOR": 3,
    "WEB ATTACK - BRUTE FORCE": 3,
    "WEB ATTACK - XSS": 3,
    "WEB ATTACK - SQL INJECTION": 3,
    "INFILTRATION": 4,
}


def canonical_to_raw_headers() -> Dict[str, str]:
    return {canon: raw_hdr for raw_hdr, canon in CIC_RAW_HEADER_ALIASES.items()}


def derive_feature_sets() -> Dict[str, List[str]]:
    """
    Derive 'cic20' and 'suricata16' raw CSV column lists directly from
    CIC_FEATURE_COLUMNS and extract_features_with_status().
    """
    rev = canonical_to_raw_headers()
    cic20_raw = [rev[c] for c in CIC_FEATURE_COLUMNS]

    representative_suricata_flow = {
        "proto": "TCP",
        "flow": {
            "duration": 1.0,
            "pkts_toserver": 10,
            "pkts_toclient": 8,
            "bytes_toserver": 1200,
            "bytes_toclient": 2400,
        },
        "tcp": {
            "fin": False,
            "syn": True,
            "rst": False,
            "psh": True,
            "ack": True,
            "urg": False,
        },
    }
    _feats, missing_canonical = extract_features_with_status(
        representative_suricata_flow,
        expected_columns=CIC_FEATURE_COLUMNS,
    )
    missing_set = set(missing_canonical)
    suricata_raw = [rev[c] for c in CIC_FEATURE_COLUMNS if c not in missing_set]
    return {"cic20": cic20_raw, "suricata16": suricata_raw}


def normalize_cic_label(raw_label: Any) -> Optional[int]:
    text = str(raw_label or "").strip()
    # Collapse dash / replacement glyph variations (e.g. \u2013, \ufffd, \x96) to '-'
    text = re.sub(r"[\u2013\u2014\ufffd\x96]+", "-", text)
    text = re.sub(r"\s*-\s*", " - ", text)
    text = re.sub(r"\s+", " ", text).upper()
    return CIC_LABEL_MAP.get(text)


def load_corrected_labels(labels_path: Optional[str]) -> Optional[Dict[str, Any]]:
    if not labels_path:
        return None
    p = Path(labels_path)
    if p.suffix.lower() == ".json":
        return json.loads(p.read_text(encoding="utf-8"))
    df_lbl = pd.read_csv(p, low_memory=False)
    df_lbl.columns = df_lbl.columns.str.strip()
    if {"raw_label", "mapped_label"}.issubset(df_lbl.columns):
        return dict(zip(df_lbl["raw_label"].astype(str).str.strip(), df_lbl["mapped_label"]))
    raise ValueError("Unsupported --labels file format; expected JSON dict or CSV with raw_label,mapped_label.")


def clean_day_dataframe(
    df: pd.DataFrame,
    feature_cols: Sequence[str],
    label_overrides: Optional[Dict[str, Any]] = None,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """
    Strip column names, clean labels, coerce features, drop inf/NaN, and drop duplicate rows
    while preserving temporal / row order.
    """
    df = df.copy()
    df.columns = df.columns.str.strip()
    initial_rows = len(df)

    label_col = "Label" if "Label" in df.columns else None
    if label_col is None:
        raise ValueError(f"Expected 'Label' column in CSV, found: {list(df.columns[:8])}")

    raw_labels = df[label_col].astype(str).str.strip()
    if label_overrides:
        raw_labels = raw_labels.replace(label_overrides)

    df["label_int"] = raw_labels.map(normalize_cic_label)
    unmapped_rows = int(df["label_int"].isna().sum())
    df = df[df["label_int"].notna()].copy()
    df["label_int"] = df["label_int"].astype(int)

    has_timestamp = "Timestamp" in df.columns
    keep_cols = (["Timestamp"] if has_timestamp else []) + list(feature_cols) + ["label_int"]
    missing_cols = [c for c in feature_cols if c not in df.columns]
    if missing_cols:
        raise ValueError(f"Missing expected feature column(s) in CSV: {missing_cols}")

    df = df[keep_cols].copy()
    for col in feature_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    before_na = len(df)
    df.dropna(subset=list(feature_cols), inplace=True)
    inf_nan_dropped = before_na - len(df)

    before_dup = len(df)
    df.drop_duplicates(keep="first", inplace=True)
    duplicates_dropped = before_dup - len(df)

    if has_timestamp:
        df["_ts_parsed"] = pd.to_datetime(df["Timestamp"], errors="coerce")
        df.dropna(subset=["_ts_parsed"], inplace=True)
        df.sort_values("_ts_parsed", kind="mergesort", inplace=True)
        df.drop(columns=["_ts_parsed"], inplace=True)

    df.reset_index(drop=True, inplace=True)
    stats = {
        "initial_rows": initial_rows,
        "unmapped_dropped": unmapped_rows,
        "inf_nan_dropped": inf_nan_dropped,
        "duplicates_dropped": duplicates_dropped,
        "clean_rows": len(df),
        "has_timestamp": has_timestamp,
    }
    return df, stats


def contiguous_temporal_split(
    df: pd.DataFrame,
    train_frac: float = 0.70,
    gap_frac: float = 0.10,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Split a single day DataFrame into contiguous blocks:
      [0 : 70%] train | [70% : 80%] dropped gap | [80% : 100%] test.
    Never shuffles or samples randomly.
    """
    n = len(df)
    train_end = int(n * train_frac)
    gap_end = int(n * (train_frac + gap_frac))
    train_df = df.iloc[:train_end].copy()
    gap_df = df.iloc[train_end:gap_end].copy()
    test_df = df.iloc[gap_end:].copy()
    return train_df, gap_df, test_df


def apply_capped_smote(
    X_train: np.ndarray,
    y_train: np.ndarray,
    cap_per_class: int = 25000,
    k_neighbors: int = 5,
    random_state: int = 42,
) -> Tuple[np.ndarray, np.ndarray, str]:
    """
    Apply SMOTE strictly to the training fold with an explicit per-class synthetic cap.
    Uses imbalanced-learn when available, or deterministic sklearn NearestNeighbors SMOTE.
    """
    unique_classes, counts = np.unique(y_train, return_counts=True)
    if len(unique_classes) < 2:
        return X_train, y_train, "skipped_single_class"

    target_counts: Dict[int, int] = {}
    for cls, cnt in zip(unique_classes, counts):
        cls_int = int(cls)
        if cnt < cap_per_class and cnt >= 2:
            target_counts[cls_int] = int(cap_per_class)

    if not target_counts:
        return X_train, y_train, "none_below_cap"

    try:
        from imblearn.over_sampling import SMOTE  # type: ignore

        min_samples = min(int(c) for cls, c in zip(unique_classes, counts) if int(cls) in target_counts)
        eff_k = max(1, min(k_neighbors, min_samples - 1))
        sm = SMOTE(sampling_strategy=target_counts, k_neighbors=eff_k, random_state=random_state)
        X_res, y_res = sm.fit_resample(X_train, y_train)
        return X_res, y_res, "imblearn_smote"
    except ImportError:
        rng = np.random.default_rng(random_state)
        X_chunks = [X_train]
        y_chunks = [y_train]
        for cls_int, target_n in target_counts.items():
            cls_mask = y_train == cls_int
            X_cls = X_train[cls_mask]
            n_cur = len(X_cls)
            n_syn = target_n - n_cur
            if n_syn <= 0 or n_cur < 2:
                continue
            eff_k = max(1, min(k_neighbors, n_cur - 1))
            nn = NearestNeighbors(n_neighbors=eff_k + 1, n_jobs=-1).fit(X_cls)
            neighbors = nn.kneighbors(X_cls, return_distance=False)[:, 1:]

            base_idx = rng.integers(0, n_cur, size=n_syn)
            nbr_choice = rng.integers(0, eff_k, size=n_syn)
            nbr_idx = neighbors[base_idx, nbr_choice]
            alpha = rng.random(size=(n_syn, 1)).astype(np.float32)
            synthetic = X_cls[base_idx] + alpha * (X_cls[nbr_idx] - X_cls[base_idx])
            X_chunks.append(synthetic.astype(X_train.dtype, copy=False))
            y_chunks.append(np.full(n_syn, cls_int, dtype=y_train.dtype))

        return np.vstack(X_chunks), np.concatenate(y_chunks), "sklearn_knn_smote"


def _compute_metrics(
    clf: RandomForestClassifier,
    X_test_s: np.ndarray,
    y_test: np.ndarray,
    latency_samples: int = 500,
) -> Dict[str, Any]:
    y_pred = clf.predict(X_test_s)
    labels = list(range(len(CLASS_NAMES)))
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    macro_f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))

    prec, rec, f1_arr, sup = precision_recall_fscore_support(
        y_test, y_pred, labels=labels, zero_division=0
    )
    per_class = {}
    for i, cname in enumerate(CLASS_NAMES):
        per_class[cname] = {
            "precision": round(float(prec[i]), 4),
            "recall": round(float(rec[i]), 4),
            "f1": round(float(f1_arr[i]), 4),
            "support": int(sup[i]),
        }

    # False-positive rate: actual Normal (0) flagged as any Attack (!= 0)
    benign_mask = y_test == 0
    actual_benign = int(np.sum(benign_mask))
    false_positives = int(np.sum((y_test == 0) & (y_pred != 0)))
    fpr = round(false_positives / actual_benign, 6) if actual_benign > 0 else 0.0

    # Single-flow inference latency (p50 / p95 in ms)
    n_probe = min(latency_samples, len(X_test_s))
    lat_ms: List[float] = []
    if n_probe > 0:
        _ = clf.predict(X_test_s[:1])  # warmup
        for i in range(n_probe):
            t0 = time.perf_counter()
            clf.predict(X_test_s[i : i + 1])
            lat_ms.append((time.perf_counter() - t0) * 1000.0)
    ordered = sorted(lat_ms) if lat_ms else [0.0]
    p50_ms = round(float(statistics.median(ordered)), 3)
    p95_idx = min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))
    p95_ms = round(float(ordered[p95_idx]), 3)

    return {
        "macro_f1": round(macro_f1, 4),
        "false_positive_rate": fpr,
        "benign_false_positives": false_positives,
        "benign_total": actual_benign,
        "per_class": per_class,
        "confusion_matrix": cm.tolist(),
        "inference_p50_ms": p50_ms,
        "inference_p95_ms": p95_ms,
        "latency_probe_samples": n_probe,
    }


def _format_markdown_report(run_summary: Dict[str, Any]) -> str:
    lines = [
        f"# Evaluation Run `{run_summary['run_id']}`",
        f"- **Data dir:** `{run_summary['data_dir']}`",
        f"- **Split rule:** 70% train / 10% gap dropped / 20% test (`{run_summary['split_basis']}`)",
        f"- **Corrected labels:** `{run_summary['corrected_labels']}`",
        "",
        "| Feature Set | # Features | Macro-F1 | FPR (Benign->Attack) | p50 ms | p95 ms |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for fs_name, res in run_summary["evaluations"].items():
        lines.append(
            f"| `{fs_name}` | {res['n_features']} | {res['macro_f1']:.4f} | "
            f"{res['false_positive_rate']:.4%} | {res['inference_p50_ms']:.2f} | {res['inference_p95_ms']:.2f} |"
        )
    lines.append("")
    lines.append("| Feature Set | Class | Precision | Recall | F1 | Support |")
    lines.append("| :--- | :--- | :---: | :---: | :---: | ---: |")
    for fs_name, res in run_summary["evaluations"].items():
        for cname, m in res["per_class"].items():
            lines.append(
                f"| `{fs_name}` | {cname} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} | {m['support']:,} |"
            )
    return "\n".join(lines)


def run_evaluation(
    data_dir: str,
    feature_sets: Sequence[str],
    labels_path: Optional[str] = None,
    n_estimators: int = 100,
    max_depth: int = 20,
    smote_cap: int = 25000,
    random_state: int = 42,
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    data_path = Path(data_dir)
    if not data_path.exists():
        raise FileNotFoundError(f"--data-dir does not exist: {data_path}")

    csv_files = sorted(data_path.glob("*.csv")) if data_path.is_dir() else [data_path]
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found under {data_path}")

    derived_sets = derive_feature_sets()
    cic20_cols = derived_sets["cic20"]
    label_overrides = load_corrected_labels(labels_path)

    train_frames: List[pd.DataFrame] = []
    test_frames: List[pd.DataFrame] = []
    per_file_stats: List[Dict[str, Any]] = []
    any_timestamp = False
    day_class_presence: Dict[str, List[int]] = {}

    for csv_file in csv_files:
        raw_df = pd.read_csv(csv_file, low_memory=False)
        clean_df, st = clean_day_dataframe(raw_df, cic20_cols, label_overrides=label_overrides)
        any_timestamp = any_timestamp or st["has_timestamp"]
        tr_df, gap_df, te_df = contiguous_temporal_split(clean_df)
        train_frames.append(tr_df)
        test_frames.append(te_df)
        st["file"] = csv_file.name
        st["train_rows"] = len(tr_df)
        st["gap_rows_dropped"] = len(gap_df)
        st["test_rows"] = len(te_df)
        per_file_stats.append(st)
        day_class_presence[csv_file.name] = sorted(int(c) for c in clean_df["label_int"].unique())

    full_train = pd.concat(train_frames, ignore_index=True)
    full_test = pd.concat(test_frames, ignore_index=True)
    y_train_base = full_train["label_int"].values
    y_test = full_test["label_int"].values

    run_id = datetime.now(timezone.utc).strftime("eval_%Y%m%dT%H%M%SZ")
    results_root = Path(output_dir) if output_dir else (Path(__file__).resolve().parent / "results")
    artifacts_dir = results_root / "artifacts"
    results_root.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    evaluations: Dict[str, Any] = {}
    for fs_name in feature_sets:
        cols = derived_sets[fs_name]
        X_train = full_train[cols].values.astype(np.float32)
        X_test = full_test[cols].values.astype(np.float32)

        scaler = StandardScaler()
        X_train_s = scaler.fit_transform(X_train)
        X_test_s = scaler.transform(X_test)

        X_train_sm, y_train_sm, smote_impl = apply_capped_smote(
            X_train_s, y_train_base, cap_per_class=smote_cap, random_state=random_state
        )

        clf = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            n_jobs=-1,
            random_state=random_state,
            class_weight="balanced",
            min_samples_split=5,
            min_samples_leaf=2,
        )
        t0 = time.perf_counter()
        clf.fit(X_train_sm, y_train_sm)
        train_s = round(time.perf_counter() - t0, 2)

        metrics = _compute_metrics(clf, X_test_s, y_test)
        model_file = artifacts_dir / f"{run_id}_{fs_name}_rf.pkl"
        scaler_file = artifacts_dir / f"{run_id}_{fs_name}_scaler.pkl"
        joblib.dump(clf, model_file)
        joblib.dump(scaler, scaler_file)

        evaluations[fs_name] = {
            "n_features": len(cols),
            "features": cols,
            "train_rows_pre_smote": int(len(X_train)),
            "train_rows_post_smote": int(len(X_train_sm)),
            "test_rows": int(len(X_test)),
            "smote_implementation": smote_impl,
            "smote_cap_per_class": smote_cap,
            "train_seconds": train_s,
            "model_artifact": str(model_file.relative_to(REPO_ROOT)),
            "scaler_artifact": str(scaler_file.relative_to(REPO_ROOT)),
            **metrics,
        }

    summary = {
        "run_id": run_id,
        "data_dir": str(data_path),
        "corrected_labels": "applied" if label_overrides else "not applied",
        "split_basis": "Timestamp" if any_timestamp else "row_order (no Timestamp column in CSVs)",
        "split_fractions": {"train": 0.70, "gap_dropped": 0.10, "test": 0.20},
        "day_files": per_file_stats,
        "day_class_presence": day_class_presence,
        "evaluations": evaluations,
    }

    json_path = results_root / f"{run_id}.json"
    md_path = results_root / f"{run_id}.md"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    md_table = _format_markdown_report(summary)
    md_path.write_text(md_table, encoding="utf-8")
    summary["json_path"] = str(json_path)
    summary["md_path"] = str(md_path)
    summary["markdown_table"] = md_table
    return summary


def main():
    parser = argparse.ArgumentParser(description="CyberShield Leakage-Free ML Evaluation Harness")
    parser.add_argument("--data-dir", required=True, help="Directory of CIC-IDS2017 day CSVs (no download).")
    parser.add_argument(
        "--feature-set",
        choices=["cic20", "suricata16", "both"],
        default="both",
        help="Feature subset to train/evaluate.",
    )
    parser.add_argument("--labels", default=None, help="Optional corrected label mapping CSV/JSON.")
    parser.add_argument("--estimators", type=int, default=100)
    parser.add_argument("--depth", type=int, default=20)
    parser.add_argument("--smote-cap", type=int, default=25000)
    parser.add_argument("--output-dir", default=None)
    args = parser.parse_args()

    sets = ["cic20", "suricata16"] if args.feature_set == "both" else [args.feature_set]
    summary = run_evaluation(
        data_dir=args.data_dir,
        feature_sets=sets,
        labels_path=args.labels,
        n_estimators=args.estimators,
        max_depth=args.depth,
        smote_cap=args.smote_cap,
        output_dir=args.output_dir,
    )
    print(summary["markdown_table"])
    print(f"\nSaved JSON: {summary['json_path']}")
    print(f"Saved MD:   {summary['md_path']}")


if __name__ == "__main__":
    main()
