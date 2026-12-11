"""
Paper-Valid Reproducible ML Evaluation Harness (Phase 2).

Features:
  - TrafficLabelling detection (Timestamp, Source IP, Flow ID) with warning fallback.
  - Native CIC-IDS2017 family taxonomy ('cic7') + optional '--taxonomy nsl5'.
  - Global exact-feature deduplication + inf/NaN tracking (0 shared train/test duplicates).
  - K=10 contiguous chunks per day with N-row boundary gaps dropped and coverage-aware
    train/test chunk assignment so classes with >=2 chunks appear in both splits.
  - Training-fold-only capped SMOTE + 3-seed evaluation (mean +/- std).
  - Macro-F1 strictly over classes with test_support > 0 (lists excluded & <50 classes).
  - Single-row (n_jobs=1, 1000 rows p50/p95) and batch-256 amortized latency + artifact size.

Never touches live backend models or backend files.
"""

import argparse
import itertools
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

CIC7_CLASS_NAMES = [
    "Benign",
    "DoS/DDoS",
    "PortScan",
    "BruteForce",
    "WebAttack",
    "Bot",
    "Infiltration/Heartbleed/Other",
]

NSL5_CLASS_NAMES = ["Normal", "DoS", "Probe", "R2L", "U2R"]

# Raw CIC-IDS2017 label -> (cic7_idx, nsl5_idx, normalized_raw_name)
RAW_TO_TAXONOMY: Dict[str, Tuple[int, int, str]] = {
    "BENIGN": (0, 0, "BENIGN"),
    "DOS SLOWLORIS": (1, 1, "DoS slowloris"),
    "DOS SLOWHTTPTEST": (1, 1, "DoS Slowhttptest"),
    "DOS HULK": (1, 1, "DoS Hulk"),
    "DOS GOLDENEYE": (1, 1, "DoS GoldenEye"),
    "DDOS": (1, 1, "DDoS"),
    "PORTSCAN": (2, 2, "PortScan"),
    "FTP-PATATOR": (3, 3, "FTP-Patator"),
    "SSH-PATATOR": (3, 3, "SSH-Patator"),
    "WEB ATTACK-BRUTE FORCE": (4, 3, "Web Attack - Brute Force"),
    "WEB ATTACK-XSS": (4, 3, "Web Attack - XSS"),
    "WEB ATTACK-SQL INJECTION": (4, 3, "Web Attack - Sql Injection"),
    "BOT": (5, 2, "Bot"),
    "INFILTRATION": (6, 4, "Infiltration"),
    "HEARTBLEED": (6, 1, "Heartbleed"),
}


def get_class_names(taxonomy: str) -> List[str]:
    return CIC7_CLASS_NAMES if taxonomy == "cic7" else NSL5_CLASS_NAMES


def build_mapping_table(taxonomy: str) -> List[Dict[str, str]]:
    names = get_class_names(taxonomy)
    idx_pos = 0 if taxonomy == "cic7" else 1
    return [{"raw_label": tup[2], "family": names[tup[idx_pos]]} for tup in RAW_TO_TAXONOMY.values()]


def canonical_to_raw_headers() -> Dict[str, str]:
    return {canon: raw_hdr for raw_hdr, canon in CIC_RAW_HEADER_ALIASES.items()}


def derive_feature_sets() -> Dict[str, List[str]]:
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


def normalize_label_key(raw_label: Any) -> str:
    text = str(raw_label or "").strip()
    text = re.sub(r"[\u2013\u2014\ufffd\x96]+", "-", text)
    text = re.sub(r"\s*-\s*", "-", text)
    return re.sub(r"\s+", " ", text).upper()


def map_label(raw_label: Any, taxonomy: str = "cic7") -> Optional[int]:
    key = normalize_label_key(raw_label)
    if key in RAW_TO_TAXONOMY:
        return RAW_TO_TAXONOMY[key][0] if taxonomy == "cic7" else RAW_TO_TAXONOMY[key][1]
    return 6 if (taxonomy == "cic7" and key) else None


def parse_trafficlabelling_timestamps(series: pd.Series) -> pd.Series:
    """Parse CIC-IDS2017 TrafficLabelling timestamps (dayfirst) and shift 12h afternoon hours (<8) by +12h."""
    ts = pd.to_datetime(series, dayfirst=True, format="mixed", errors="coerce").copy()
    pm_mask = ts.notna() & (ts.dt.hour < 8)
    if pm_mask.any():
        ts.loc[pm_mask] = ts.loc[pm_mask] + pd.Timedelta(hours=12)
    return ts


def load_corrected_labels(labels_path: Optional[str]) -> Optional[Dict[str, str]]:
    if not labels_path:
        return None
    p = Path(labels_path)
    if p.suffix.lower() == ".json":
        return json.loads(p.read_text(encoding="utf-8"))
    df_lbl = pd.read_csv(p, low_memory=False)
    df_lbl.columns = df_lbl.columns.str.strip()
    if {"raw_label", "mapped_label"}.issubset(df_lbl.columns):
        return dict(zip(df_lbl["raw_label"].astype(str).str.strip(), df_lbl["mapped_label"].astype(str).str.strip()))
    raise ValueError("Unsupported --labels format; expected JSON dict or CSV with raw_label,mapped_label.")


def clean_day_dataframe(
    df: pd.DataFrame,
    feature_cols: Sequence[str],
    taxonomy: str = "cic7",
    label_overrides: Optional[Dict[str, str]] = None,
    file_name: str = "<df>",
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    df = df.copy()
    df.columns = df.columns.str.strip()
    rows_before = len(df)

    if "Label" not in df.columns:
        raise ValueError(f"Expected 'Label' column in {file_name}, found {list(df.columns[:8])}")

    has_traffic_meta = all(col in df.columns for col in ("Timestamp", "Source IP", "Flow ID"))
    if not has_traffic_meta:
        print(
            f"[WARN] {file_name}: TrafficLabelling columns (Timestamp, Source IP, Flow ID) absent; "
            "falling back to CSV row order."
        )

    raw_labels = df["Label"].astype(str).str.strip()
    if label_overrides:
        raw_labels = raw_labels.replace(label_overrides)

    df["label_int"] = raw_labels.map(lambda v: map_label(v, taxonomy=taxonomy))
    unmapped_dropped = int(df["label_int"].isna().sum())
    df = df[df["label_int"].notna()].copy()
    df["label_int"] = df["label_int"].astype(int)

    missing_cols = [c for c in feature_cols if c not in df.columns]
    if missing_cols:
        raise ValueError(f"Missing expected feature column(s) in {file_name}: {missing_cols}")

    meta_cols = [c for c in ("Timestamp", "Source IP", "Flow ID") if c in df.columns]
    df = df[meta_cols + list(feature_cols) + ["label_int"]].copy()

    for col in feature_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    inf_mask = np.isinf(df[list(feature_cols)].to_numpy(dtype=np.float64, copy=False))
    inf_values_count = int(inf_mask.sum())
    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    before_na = len(df)
    df.dropna(subset=list(feature_cols), inplace=True)
    inf_nan_rows_dropped = before_na - len(df)

    ts_min_str = None
    ts_max_str = None
    if has_traffic_meta:
        df["_ts_sort"] = parse_trafficlabelling_timestamps(df["Timestamp"])
        df.dropna(subset=["_ts_sort"], inplace=True)
        df.sort_values(["_ts_sort", "Flow ID", "Source IP"], kind="mergesort", inplace=True)
        if not df["_ts_sort"].is_monotonic_increasing:
            raise AssertionError(f"{file_name}: rows are not sorted by corrected timestamp")
        if len(df) > 0:
            ts_min_str = str(df["_ts_sort"].iloc[0])
            ts_max_str = str(df["_ts_sort"].iloc[-1])
            print(f"[TS] {file_name}: min={ts_min_str} max={ts_max_str}")
        df.drop(columns=["_ts_sort"], inplace=True)

    before_dup = len(df)
    df.drop_duplicates(subset=list(feature_cols), keep="first", inplace=True)
    intra_dups_dropped = before_dup - len(df)

    df.reset_index(drop=True, inplace=True)
    stats = {
        "file": file_name,
        "has_traffic_labelling_cols": has_traffic_meta,
        "ts_min": ts_min_str,
        "ts_max": ts_max_str,
        "rows_before_clean": rows_before,
        "unmapped_dropped": unmapped_dropped,
        "inf_values_found": inf_values_count,
        "inf_nan_rows_dropped": inf_nan_rows_dropped,
        "intra_day_dups_dropped": intra_dups_dropped,
        "rows_after_intra_dedupe": len(df),
    }
    return df, stats


def split_day_k_chunks(
    df: pd.DataFrame,
    k_chunks: int = 10,
    gap_rows: int = 100,
    test_chunks: int = 2,
) -> Tuple[pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """
    Split a day DataFrame into K=10 contiguous chunks, drop N=gap_rows at every
    chunk boundary, and assign test_chunks of K to test so every class present
    in >=2 chunks appears in both train and test.
    """
    n = len(df)
    if n < k_chunks * 2:
        raise ValueError(f"Too few rows ({n}) to split into {k_chunks} chunks.")

    bounds = np.linspace(0, n, k_chunks + 1, dtype=int)
    effective_gap = min(gap_rows, max(0, (bounds[1] - bounds[0]) // 4))

    chunks: List[pd.DataFrame] = []
    chunk_cls_counts: List[Dict[int, int]] = []
    dropped_gap_rows = 0

    for idx in range(k_chunks):
        start = int(bounds[idx])
        end = int(bounds[idx + 1])
        if idx > 0 and effective_gap > 0:
            drop_here = min(effective_gap, max(0, end - start - 1))
            start += drop_here
            dropped_gap_rows += drop_here
        part = df.iloc[start:end].copy()
        chunks.append(part)
        vc = part["label_int"].value_counts().to_dict()
        chunk_cls_counts.append({int(k): int(v) for k, v in vc.items()})

    total_counts: Dict[int, int] = {}
    cls_chunks: Dict[int, List[int]] = {}
    for c_idx, cmap in enumerate(chunk_cls_counts):
        for cls, cnt in cmap.items():
            total_counts[cls] = total_counts.get(cls, 0) + cnt
            cls_chunks.setdefault(cls, []).append(c_idx)

    multi_chunk_classes = {cls for cls, clist in cls_chunks.items() if len(clist) >= 2}
    target_ratio = test_chunks / float(k_chunks)

    best_combo = tuple(range(k_chunks - test_chunks, k_chunks))
    best_score = (-1, -1e9)

    for combo in itertools.combinations(range(k_chunks), test_chunks):
        test_set = set(combo)
        covered = 0
        ratio_err = 0.0
        for cls in multi_chunk_classes:
            te_cnt = sum(chunk_cls_counts[i].get(cls, 0) for i in test_set)
            tot = total_counts[cls]
            if 0 < te_cnt < tot:
                covered += 1
            ratio_err += abs((te_cnt / tot) - target_ratio)
        score = (covered, -ratio_err)
        if score > best_score:
            best_score = score
            best_combo = combo

    test_indices = set(best_combo)
    train_df = pd.concat([chunks[i] for i in range(k_chunks) if i not in test_indices], ignore_index=True)
    test_df = pd.concat([chunks[i] for i in range(k_chunks) if i in test_indices], ignore_index=True)

    meta = {
        "k_chunks": k_chunks,
        "gap_rows_per_boundary": effective_gap,
        "gap_rows_dropped": dropped_gap_rows,
        "test_chunk_indices": sorted(test_indices),
        "train_chunk_indices": [i for i in range(k_chunks) if i not in test_indices],
        "train_rows": len(train_df),
        "test_rows": len(test_df),
    }
    return train_df, test_df, meta


def _row_hashes(df: pd.DataFrame, feature_cols: Sequence[str]) -> np.ndarray:
    arr = np.ascontiguousarray(df[list(feature_cols)].to_numpy(dtype=np.float32, copy=False))
    return pd.util.hash_array(np.array([row.tobytes() for row in arr], dtype=object))


def count_and_remove_cross_split_duplicates(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    feature_cols: Sequence[str],
) -> Tuple[pd.DataFrame, int]:
    train_hashes = set(_row_hashes(train_df, feature_cols).tolist())
    test_hashes = _row_hashes(test_df, feature_cols)
    dup_mask = np.array([h in train_hashes for h in test_hashes], dtype=bool)
    n_shared = int(dup_mask.sum())
    if n_shared > 0:
        test_df = test_df.loc[~dup_mask].reset_index(drop=True)
    return test_df, n_shared


def apply_capped_smote(
    X_train: np.ndarray,
    y_train: np.ndarray,
    cap_per_class: int = 15000,
    k_neighbors: int = 5,
    random_state: int = 42,
) -> Tuple[np.ndarray, np.ndarray, str]:
    unique_classes, counts = np.unique(y_train, return_counts=True)
    if len(unique_classes) < 2:
        return X_train, y_train, "skipped_single_class"

    target_counts = {
        int(cls): int(cap_per_class)
        for cls, cnt in zip(unique_classes, counts)
        if 2 <= cnt < cap_per_class
    }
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
            X_cls = X_train[y_train == cls_int]
            n_cur = len(X_cls)
            n_syn = target_n - n_cur
            if n_syn <= 0 or n_cur < 2:
                continue
            eff_k = max(1, min(k_neighbors, n_cur - 1))
            nn = NearestNeighbors(n_neighbors=eff_k + 1, n_jobs=-1).fit(X_cls)
            neighbors = nn.kneighbors(X_cls, return_distance=False)[:, 1:]
            base_idx = rng.integers(0, n_cur, size=n_syn)
            nbr_idx = neighbors[base_idx, rng.integers(0, eff_k, size=n_syn)]
            alpha = rng.random(size=(n_syn, 1)).astype(np.float32)
            synthetic = X_cls[base_idx] + alpha * (X_cls[nbr_idx] - X_cls[base_idx])
            X_chunks.append(synthetic.astype(X_train.dtype, copy=False))
            y_chunks.append(np.full(n_syn, cls_int, dtype=y_train.dtype))
        return np.vstack(X_chunks), np.concatenate(y_chunks), "sklearn_knn_smote"


def measure_latency_njobs1(
    clf: RandomForestClassifier,
    X_test_s: np.ndarray,
    single_rows: int = 1000,
    batch_size: int = 256,
) -> Dict[str, Any]:
    orig_jobs = clf.n_jobs
    clf.n_jobs = 1
    try:
        n_single = min(single_rows, len(X_test_s))
        single_ms: List[float] = []
        if n_single > 0:
            _ = clf.predict(X_test_s[:1])  # warm-up
            for i in range(n_single):
                t0 = time.perf_counter()
                clf.predict(X_test_s[i : i + 1])
                single_ms.append((time.perf_counter() - t0) * 1000.0)
        ordered = sorted(single_ms) if single_ms else [0.0]
        p50 = round(float(statistics.median(ordered)), 3)
        p95 = round(float(ordered[min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))]), 3)

        actual_bs = min(batch_size, len(X_test_s))
        n_batches = max(1, min(10, len(X_test_s) // max(1, actual_bs))) if actual_bs > 0 else 0
        batch_per_row_ms: List[float] = []
        if actual_bs > 0:
            _ = clf.predict(X_test_s[:actual_bs])  # warm-up
            for b in range(n_batches):
                start = (b * actual_bs) % max(1, len(X_test_s) - actual_bs + 1)
                chunk = X_test_s[start : start + actual_bs]
                t0 = time.perf_counter()
                clf.predict(chunk)
                batch_per_row_ms.append(((time.perf_counter() - t0) * 1000.0) / len(chunk))
        batch_amort_ms = round(float(statistics.mean(batch_per_row_ms)), 4) if batch_per_row_ms else 0.0
    finally:
        clf.n_jobs = orig_jobs

    return {
        "n_jobs_eval": 1,
        "single_row_samples": n_single,
        "single_p50_ms": p50,
        "single_p95_ms": p95,
        "batch_size": batch_size,
        "batch_256_amortized_ms": batch_amort_ms,
    }


def evaluate_single_seed(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
    class_names: List[str],
    seed: int,
    n_estimators: int,
    max_depth: int,
    smote_cap: int,
    measure_lat: bool = False,
) -> Tuple[Dict[str, Any], RandomForestClassifier, StandardScaler]:
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    X_train_sm, y_train_sm, smote_impl = apply_capped_smote(
        X_train_s, y_train, cap_per_class=smote_cap, random_state=seed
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
    clf.fit(X_train_sm, y_train_sm)
    train_s = round(time.perf_counter() - t0, 2)

    y_pred = clf.predict(X_test_s)
    labels_all = list(range(len(class_names)))
    cm = confusion_matrix(y_test, y_pred, labels=labels_all)
    prec, rec, f1_arr, sup = precision_recall_fscore_support(
        y_test, y_pred, labels=labels_all, zero_division=0
    )

    supported_indices = [i for i, s in enumerate(sup) if int(s) > 0]
    excluded_classes = [class_names[i] for i, s in enumerate(sup) if int(s) == 0]
    low_support_classes = [
        {"class": class_names[i], "test_support": int(sup[i])}
        for i in supported_indices
        if int(sup[i]) < 50
    ]

    macro_f1_supported = (
        float(f1_score(y_test, y_pred, labels=supported_indices, average="macro", zero_division=0))
        if supported_indices
        else 0.0
    )

    actual_benign = int(np.sum(y_test == 0))
    fp_benign = int(np.sum((y_test == 0) & (y_pred != 0)))
    fpr = round(fp_benign / actual_benign, 6) if actual_benign > 0 else 0.0

    per_class = {
        class_names[i]: {
            "precision": float(prec[i]),
            "recall": float(rec[i]),
            "f1": float(f1_arr[i]),
            "support": int(sup[i]),
        }
        for i in supported_indices
    }

    lat = measure_latency_njobs1(clf, X_test_s) if measure_lat else None
    out = {
        "seed": seed,
        "train_rows_pre_smote": int(len(X_train)),
        "train_rows_post_smote": int(len(X_train_sm)),
        "smote_impl": smote_impl,
        "train_seconds": train_s,
        "macro_f1": macro_f1_supported,
        "fpr": fpr,
        "excluded_zero_support_classes": excluded_classes,
        "low_support_lt_50": low_support_classes,
        "per_class": per_class,
        "confusion_matrix": cm.tolist(),
        "latency": lat,
    }
    return out, clf, scaler


def _mean_std(vals: List[float], digits: int = 4) -> Dict[str, float]:
    mean_v = float(statistics.mean(vals))
    std_v = float(statistics.stdev(vals)) if len(vals) > 1 else 0.0
    return {"mean": round(mean_v, digits), "std": round(std_v, digits)}


def _format_markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# Paper-Valid Evaluation `{summary['run_id']}` (`{summary['taxonomy']}`)",
        f"- **Data:** `{summary['data_dir']}` | **Split:** K=10 chunks/day, gap={summary['gap_rows']} rows/boundary | **Seeds:** {summary['seeds']}",
        f"- **Shared Train/Test Duplicates:** `{summary['cleaning_totals']['shared_train_test_duplicates']}` | **Corrected labels:** `{summary['corrected_labels']}`",
        "",
        "| Feature Set | #Feat | Macro-F1 (mean+/-std) | FPR (mean+/-std) | Single p50/p95 ms (n_jobs=1) | Batch-256 ms/row | Model MB |",
        "| :--- | :-: | :---: | :---: | :---: | :---: | :-: |",
    ]
    for fs_name, ev in summary["evaluations"].items():
        lat = ev["latency"]
        lines.append(
            f"| `{fs_name}` | {ev['n_features']} | "
            f"{ev['macro_f1']['mean']:.4f} +/- {ev['macro_f1']['std']:.4f} | "
            f"{ev['fpr']['mean']*100:.3f}% +/- {ev['fpr']['std']*100:.3f}% | "
            f"{lat['single_p50_ms']:.3f} / {lat['single_p95_ms']:.3f} | "
            f"{lat['batch_256_amortized_ms']:.4f} | {ev['model_size_mb']:.2f} |"
        )
    lines.append("")
    lines.append("| Class | Train Support | Test Support | cic20 F1 | suricata16 F1 | Flag |")
    lines.append("| :--- | ---: | ---: | :---: | :---: | :--- |")
    cic_pc = summary["evaluations"].get("cic20", {}).get("per_class", {})
    sur_pc = summary["evaluations"].get("suricata16", {}).get("per_class", {})
    for cname, cnt in summary["class_counts"].items():
        c_f1 = f"{cic_pc[cname]['f1']['mean']:.4f} +/- {cic_pc[cname]['f1']['std']:.4f}" if cname in cic_pc else "excluded"
        s_f1 = f"{sur_pc[cname]['f1']['mean']:.4f} +/- {sur_pc[cname]['f1']['std']:.4f}" if cname in sur_pc else "excluded"
        flag = "LOW (<50)" if 0 < cnt["test"] < 50 else ("EXCLUDED (0)" if cnt["test"] == 0 else "OK")
        lines.append(f"| {cname} | {cnt['train']:,} | {cnt['test']:,} | {c_f1} | {s_f1} | {flag} |")
    return "\n".join(lines)


def run_evaluation(
    data_dir: str,
    feature_sets: Sequence[str],
    taxonomy: str = "cic7",
    labels_path: Optional[str] = None,
    k_chunks: int = 10,
    gap_rows: int = 100,
    test_chunks: int = 2,
    seeds: Sequence[int] = (42, 43, 44),
    n_estimators: int = 50,
    max_depth: int = 20,
    smote_cap: int = 15000,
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
    class_names = get_class_names(taxonomy)
    label_overrides = load_corrected_labels(labels_path)

    train_frames: List[pd.DataFrame] = []
    test_frames: List[pd.DataFrame] = []
    file_reports: List[Dict[str, Any]] = []
    any_traffic_meta = False

    rows_before_all = 0
    rows_after_intra = 0
    inf_vals_all = 0
    inf_nan_dropped_all = 0
    intra_dups_all = 0
    gap_dropped_all = 0

    for csv_file in csv_files:
        try:
            raw_df = pd.read_csv(csv_file, low_memory=False)
        except UnicodeDecodeError:
            raw_df = pd.read_csv(csv_file, low_memory=False, encoding="cp1252")
        clean_df, st = clean_day_dataframe(
            raw_df,
            cic20_cols,
            taxonomy=taxonomy,
            label_overrides=label_overrides,
            file_name=csv_file.name,
        )
        any_traffic_meta = any_traffic_meta or st["has_traffic_labelling_cols"]
        tr_df, te_df, split_meta = split_day_k_chunks(
            clean_df, k_chunks=k_chunks, gap_rows=gap_rows, test_chunks=test_chunks
        )
        train_frames.append(tr_df)
        test_frames.append(te_df)

        rows_before_all += st["rows_before_clean"]
        rows_after_intra += st["rows_after_intra_dedupe"]
        inf_vals_all += st["inf_values_found"]
        inf_nan_dropped_all += st["inf_nan_rows_dropped"]
        intra_dups_all += st["intra_day_dups_dropped"]
        gap_dropped_all += split_meta["gap_rows_dropped"]
        file_reports.append({**st, **split_meta})

    full_train = pd.concat(train_frames, ignore_index=True)
    full_test = pd.concat(test_frames, ignore_index=True)

    full_train.drop_duplicates(subset=cic20_cols, keep="first", inplace=True)
    full_train.reset_index(drop=True, inplace=True)
    full_test.drop_duplicates(subset=cic20_cols, keep="first", inplace=True)
    full_test, cross_dups_removed = count_and_remove_cross_split_duplicates(
        full_train, full_test, cic20_cols
    )
    _, verify_shared = count_and_remove_cross_split_duplicates(full_train, full_test, cic20_cols)
    if verify_shared != 0:
        raise RuntimeError(f"Expected 0 shared duplicates between train and test, got {verify_shared}")

    y_train_base = full_train["label_int"].values
    y_test = full_test["label_int"].values

    class_counts: Dict[str, Dict[str, Any]] = {}
    for idx, cname in enumerate(class_names):
        tr_c = int(np.sum(y_train_base == idx))
        te_c = int(np.sum(y_test == idx))
        class_counts[cname] = {
            "train": tr_c,
            "test": te_c,
            "low_support_lt_50": 0 < te_c < 50,
            "excluded_from_macro_f1": te_c == 0,
        }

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

        seed_runs: List[Dict[str, Any]] = []
        last_clf = None
        last_scaler = None
        for idx_s, seed in enumerate(seeds):
            res, clf, scaler = evaluate_single_seed(
                X_train,
                y_train_base,
                X_test,
                y_test,
                class_names=class_names,
                seed=int(seed),
                n_estimators=n_estimators,
                max_depth=max_depth,
                smote_cap=smote_cap,
                measure_lat=(idx_s == 0),
            )
            seed_runs.append(res)
            last_clf = clf
            last_scaler = scaler

        model_file = artifacts_dir / f"{run_id}_{fs_name}_rf.pkl"
        scaler_file = artifacts_dir / f"{run_id}_{fs_name}_scaler.pkl"
        joblib.dump(last_clf, model_file)
        joblib.dump(last_scaler, scaler_file)
        model_mb = round(model_file.stat().st_size / (1024 * 1024), 2)

        per_class_agg: Dict[str, Any] = {}
        for cname in seed_runs[0]["per_class"].keys():
            per_class_agg[cname] = {
                "precision": _mean_std([r["per_class"][cname]["precision"] for r in seed_runs]),
                "recall": _mean_std([r["per_class"][cname]["recall"] for r in seed_runs]),
                "f1": _mean_std([r["per_class"][cname]["f1"] for r in seed_runs]),
                "support": seed_runs[0]["per_class"][cname]["support"],
            }

        evaluations[fs_name] = {
            "n_features": len(cols),
            "n_estimators": n_estimators,
            "model_size_mb": model_mb,
            "model_artifact": str(model_file.relative_to(REPO_ROOT)),
            "scaler_artifact": str(scaler_file.relative_to(REPO_ROOT)),
            "smote_impl": seed_runs[0]["smote_impl"],
            "smote_cap_per_class": smote_cap,
            "macro_f1": _mean_std([r["macro_f1"] for r in seed_runs]),
            "fpr": _mean_std([r["fpr"] for r in seed_runs], digits=6),
            "excluded_zero_support_classes": seed_runs[0]["excluded_zero_support_classes"],
            "low_support_lt_50": seed_runs[0]["low_support_lt_50"],
            "per_class": per_class_agg,
            "latency": seed_runs[0]["latency"],
            "seed_runs": seed_runs,
        }

    summary = {
        "run_id": run_id,
        "data_dir": str(data_path),
        "taxonomy": taxonomy,
        "class_mapping": build_mapping_table(taxonomy),
        "corrected_labels": "applied" if label_overrides else "not applied",
        "split_basis": (
            "Timestamp + Flow ID + Source IP (TrafficLabelling)"
            if any_traffic_meta
            else "row_order (no Timestamp/Source IP/Flow ID in MachineLearningCVE CSVs)"
        ),
        "k_chunks": k_chunks,
        "gap_rows": gap_rows,
        "seeds": list(seeds),
        "cleaning_totals": {
            "rows_before_clean": rows_before_all,
            "inf_values_found": inf_vals_all,
            "inf_nan_rows_dropped": inf_nan_dropped_all,
            "intra_day_dups_dropped": intra_dups_all,
            "rows_after_intra_dedupe": rows_after_intra,
            "gap_rows_dropped": gap_dropped_all,
            "cross_day_and_split_dups_dropped": cross_dups_removed,
            "shared_train_test_duplicates": verify_shared,
            "final_train_rows": int(len(full_train)),
            "final_test_rows": int(len(full_test)),
        },
        "class_counts": class_counts,
        "day_files": file_reports,
        "evaluations": evaluations,
    }

    json_path = results_root / f"{run_id}.json"
    md_path = results_root / f"{run_id}.md"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    md_text = _format_markdown(summary)
    md_path.write_text(md_text, encoding="utf-8")
    summary["json_path"] = str(json_path)
    summary["md_path"] = str(md_path)
    summary["markdown_table"] = md_text
    return summary


def main():
    parser = argparse.ArgumentParser(description="Paper-Valid ML Evaluation Harness")
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--feature-set", choices=["cic20", "suricata16", "both"], default="both")
    parser.add_argument("--taxonomy", choices=["cic7", "nsl5"], default="cic7")
    parser.add_argument("--labels", default=None)
    parser.add_argument("--k-chunks", type=int, default=10)
    parser.add_argument("--gap-rows", type=int, default=100)
    parser.add_argument("--test-chunks", type=int, default=2)
    parser.add_argument("--seeds", type=int, nargs="+", default=[42, 43, 44])
    parser.add_argument("--estimators", type=int, default=50)
    parser.add_argument("--depth", type=int, default=20)
    parser.add_argument("--smote-cap", type=int, default=15000)
    parser.add_argument("--output-dir", default=None)
    args = parser.parse_args()

    sets = ["cic20", "suricata16"] if args.feature_set == "both" else [args.feature_set]
    summary = run_evaluation(
        data_dir=args.data_dir,
        feature_sets=sets,
        taxonomy=args.taxonomy,
        labels_path=args.labels,
        k_chunks=args.k_chunks,
        gap_rows=args.gap_rows,
        test_chunks=args.test_chunks,
        seeds=args.seeds,
        n_estimators=args.estimators,
        max_depth=args.depth,
        smote_cap=args.smote_cap,
        output_dir=args.output_dir,
    )
    print(summary["markdown_table"])
    print(f"\nSaved JSON: {summary['json_path']}")


if __name__ == "__main__":
    main()
