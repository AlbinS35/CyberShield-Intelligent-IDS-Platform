"""
Leakage-free lazy host-sequence dataset & SMOTE window utilities for CNN-BiLSTM.

Reuses loading, timestamp parsing/cleaning, dedupe, and K-chunk time splitting
from ml_pipeline/eval_harness.py without duplicating logic.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
import torch
from sklearn.preprocessing import StandardScaler
from torch.utils.data import Dataset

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
    split_day_k_chunks,
)

SURICATA16_MANIFEST_PATH = (
    REPO_ROOT / "backend" / "detection" / "core_ml" / "model_bin" / "suricata16_manifest.json"
)


def load_suricata16_csv_columns() -> List[str]:
    """Load the canonical suricata16 features from manifest and map to CIC CSV headers."""
    manifest = json.loads(SURICATA16_MANIFEST_PATH.read_text(encoding="utf-8"))
    canon_to_csv = {canon: raw_hdr for raw_hdr, canon in CIC_RAW_HEADER_ALIASES.items()}
    return [canon_to_csv[c] for c in manifest["features"]]


def _read_csv_safe(csv_file: Path) -> pd.DataFrame:
    try:
        return pd.read_csv(csv_file, low_memory=False)
    except UnicodeDecodeError:
        return pd.read_csv(csv_file, low_memory=False, encoding="cp1252")


def _tag_contiguous_blocks(df: pd.DataFrame, day_name: str, seq_col: str = "_seq_pos") -> pd.DataFrame:
    out = df.copy()
    if len(out) == 0:
        out["_block_key"] = pd.Series([], dtype=object)
        return out
    jumps = out[seq_col].diff().fillna(1).ne(1).cumsum()
    out["_block_key"] = [f"{day_name}::{int(b)}" for b in jumps]
    return out


def build_lazy_host_window_indices(
    df: pd.DataFrame,
    window_size: int = 10,
    host_col: str = "Source IP",
    block_col: str = "_block_key",
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Build lazy (N, W) int32 row-index windows per host within each contiguous split block.

    Rows in `df` are assumed already time-ordered within each block.
    Missing left timesteps are encoded as -1 (expanded on-the-fly to 0.0 + mask=0.0).
    Target label for each window is the label of its final flow.
    """
    n = len(df)
    if n == 0:
        return np.empty((0, window_size), dtype=np.int32), np.empty((0,), dtype=np.int64)

    win_idx = np.full((n, window_size), -1, dtype=np.int32)
    labels = df["label_int"].to_numpy(dtype=np.int64, copy=False)

    has_host = host_col in df.columns
    has_block = block_col in df.columns
    if has_block and has_host:
        keys = list(zip(df[block_col].astype(str), df[host_col].astype(str)))
    elif has_host:
        keys = df[host_col].astype(str).tolist()
    elif has_block:
        keys = df[block_col].astype(str).tolist()
    else:
        keys = ["_all"] * n

    groups: Dict[Any, List[int]] = {}
    for pos, key in enumerate(keys):
        groups.setdefault(key, []).append(pos)

    for row_positions in groups.values():
        m = len(row_positions)
        for j, target_row in enumerate(row_positions):
            start = max(0, j - window_size + 1)
            history = row_positions[start : j + 1]
            k = len(history)
            win_idx[target_row, window_size - k :] = history

    return win_idx, labels


def cap_benign_train_windows(
    win_indices: np.ndarray,
    labels: np.ndarray,
    max_benign: int = 200_000,
    seed: int = 42,
) -> Tuple[np.ndarray, np.ndarray]:
    """Randomly sample BENIGN (label==0) train windows down to `max_benign`, keeping all attacks."""
    benign_pos = np.flatnonzero(labels == 0)
    attack_pos = np.flatnonzero(labels != 0)
    if len(benign_pos) > max_benign:
        rng = np.random.default_rng(seed)
        benign_pos = np.sort(rng.choice(benign_pos, size=max_benign, replace=False))
    keep = np.sort(np.concatenate([benign_pos, attack_pos]))
    return win_indices[keep], labels[keep]


def smote_minority_train_windows(
    X_scaled: np.ndarray,
    win_indices: np.ndarray,
    labels: np.ndarray,
    target_per_class: int = 5000,
    seed: int = 42,
) -> Tuple[Optional[np.ndarray], Optional[np.ndarray], Optional[np.ndarray]]:
    """
    Apply SMOTE up to `target_per_class` on flattened real train windows for classes
    with 2 <= count < target_per_class, returning ONLY synthetic (X_syn, mask_syn, y_syn).
    """
    unique_cls, counts = np.unique(labels, return_counts=True)
    minority_classes = [
        int(cls)
        for cls, cnt in zip(unique_cls, counts)
        if cls != 0 and 2 <= int(cnt) < target_per_class
    ]
    if not minority_classes:
        return None, None, None

    W = win_indices.shape[1]
    F = X_scaled.shape[1]

    # Materialize ONLY minority-class windows (< 5000 each) + benign anchors so SMOTE always sees >=2 classes
    min_mask = np.isin(labels, minority_classes)
    sel_indices = np.flatnonzero(min_mask)
    benign_idx = np.flatnonzero(labels == 0)
    if len(benign_idx) > 0:
        anchor_benign = benign_idx[: max(2, min(len(benign_idx), target_per_class))]
        combined_pos = np.concatenate([sel_indices, anchor_benign])
    else:
        combined_pos = sel_indices

    sel_win = win_indices[combined_pos]
    sel_y = labels[combined_pos]

    n_sel = len(sel_win)
    x_mat = np.zeros((n_sel, W, F), dtype=np.float32)
    valid = sel_win >= 0
    safe = np.maximum(sel_win, 0)
    x_mat[valid] = X_scaled[safe[valid]]

    x_flat = x_mat.reshape(n_sel, W * F)
    x_res, y_res, _impl = apply_capped_smote(
        x_flat, sel_y, cap_per_class=target_per_class, random_state=seed
    )
    if len(x_res) <= n_sel:
        return None, None, None

    x_syn_all = x_res[n_sel:].reshape(-1, W, F).astype(np.float32, copy=False)
    y_syn_all = y_res[n_sel:].astype(np.int64, copy=False)
    keep_min = np.isin(y_syn_all, minority_classes)
    if not keep_min.any():
        return None, None, None
    x_syn = x_syn_all[keep_min]
    y_syn = y_syn_all[keep_min]
    # Reconstruct time mask: active wherever non-zero features exist, always active at final flow t=-1
    mask_syn = (np.abs(x_syn).sum(axis=-1) > 1e-7).astype(np.float32)
    mask_syn[:, -1] = 1.0
    return x_syn, mask_syn, y_syn


class LazyHostSequenceDataset(Dataset):
    """Memory-efficient Dataset indexing lazily into X_scaled (N, F) plus optional synthetic SMOTE tail."""

    def __init__(
        self,
        X_scaled: np.ndarray,
        win_indices: np.ndarray,
        labels: np.ndarray,
        syn_X: Optional[np.ndarray] = None,
        syn_mask: Optional[np.ndarray] = None,
        syn_y: Optional[np.ndarray] = None,
    ):
        self.X_scaled = X_scaled
        self.win_indices = win_indices
        self.labels = labels.astype(np.int64, copy=False)
        self.n_real = len(win_indices)
        self.W = win_indices.shape[1] if win_indices.ndim == 2 else 10
        self.F = X_scaled.shape[1]

        self.syn_X = syn_X
        self.syn_mask = syn_mask
        self.syn_y = syn_y.astype(np.int64, copy=False) if syn_y is not None else None
        self.n_syn = len(syn_X) if syn_X is not None else 0

    def __len__(self) -> int:
        return self.n_real + self.n_syn

    def __getitem__(self, idx: int) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        if idx < self.n_real:
            row_ids = self.win_indices[idx]
            mask = (row_ids >= 0).astype(np.float32)
            x_win = np.zeros((self.W, self.F), dtype=np.float32)
            valid = row_ids >= 0
            x_win[valid] = self.X_scaled[row_ids[valid]]
            y = self.labels[idx]
        else:
            s_idx = idx - self.n_real
            x_win = self.syn_X[s_idx]
            mask = self.syn_mask[s_idx]
            y = self.syn_y[s_idx]
        return (
            torch.from_numpy(x_win),
            torch.from_numpy(mask),
            torch.tensor(int(y), dtype=torch.long),
        )

    def all_labels(self) -> np.ndarray:
        if self.n_syn > 0 and self.syn_y is not None:
            return np.concatenate([self.labels, self.syn_y])
        return self.labels

    def get_batch(self, indices: np.ndarray) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        """Vectorized batch gather over real + optional synthetic windows without Python loops."""
        real_mask = indices < self.n_real
        b_size = len(indices)
        x_out = np.zeros((b_size, self.W, self.F), dtype=np.float32)
        m_out = np.zeros((b_size, self.W), dtype=np.float32)
        y_out = np.zeros((b_size,), dtype=np.int64)

        if real_mask.any():
            r_ids = indices[real_mask]
            win_rows = self.win_indices[r_ids]
            valid = win_rows >= 0
            safe = np.maximum(win_rows, 0)
            x_real = np.zeros((len(r_ids), self.W, self.F), dtype=np.float32)
            x_real[valid] = self.X_scaled[safe[valid]]
            x_out[real_mask] = x_real
            m_out[real_mask] = valid.astype(np.float32)
            y_out[real_mask] = self.labels[r_ids]

        syn_mask_pos = ~real_mask
        if syn_mask_pos.any() and self.n_syn > 0:
            s_ids = indices[syn_mask_pos] - self.n_real
            x_out[syn_mask_pos] = self.syn_X[s_ids]
            m_out[syn_mask_pos] = self.syn_mask[s_ids]
            y_out[syn_mask_pos] = self.syn_y[s_ids]

        return (
            torch.from_numpy(x_out),
            torch.from_numpy(m_out),
            torch.from_numpy(y_out),
        )


def _subsample_blocks(df: pd.DataFrame, frac: float) -> pd.DataFrame:
    """Take a contiguous `frac` slice within each split block, anchoring near attacks if present."""
    if frac >= 1.0 or len(df) == 0:
        return df
    parts: List[pd.DataFrame] = []
    for _, grp in df.groupby("_block_key", sort=False):
        target_n = max(30, int(len(grp) * frac))
        if target_n >= len(grp):
            parts.append(grp)
            continue
        atk_positions = np.flatnonzero(grp["label_int"].to_numpy() != 0)
        if len(atk_positions) > 0:
            center = int(atk_positions[len(atk_positions) // 2])
            start = max(0, min(len(grp) - target_n, center - target_n // 2))
        else:
            start = 0
        parts.append(grp.iloc[start : start + target_n])
    return pd.concat(parts, ignore_index=True) if parts else df


def prepare_sequence_datasets(
    data_dir: str,
    window_size: int = 10,
    subsample_frac: float = 1.0,
    seed: int = 42,
    max_benign_train: int = 200_000,
    use_smote: bool = True,
    smote_target: int = 5000,
    return_test_meta: bool = False,
) -> Dict[str, Any]:
    """Load TrafficLabelling CSVs cleanly, build non-leaking splits, fit train scaler, and return Datasets."""
    data_path = Path(data_dir)
    if not data_path.exists():
        raise FileNotFoundError(f"--data-dir does not exist: {data_path}")
    csv_files = sorted(data_path.glob("*.csv")) if data_path.is_dir() else [data_path]
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found under {data_path}")

    cols = load_suricata16_csv_columns()
    train_frames: List[pd.DataFrame] = []
    val_frames: List[pd.DataFrame] = []
    test_frames: List[pd.DataFrame] = []

    for csv_file in csv_files:
        raw_df = _read_csv_safe(csv_file)
        clean_df, _st = clean_day_dataframe(raw_df, cols, taxonomy="cic7", file_name=csv_file.name)

        clean_df["_seq_pos"] = np.arange(len(clean_df), dtype=np.int64)
        day_train_all, day_test, _ = split_day_k_chunks(clean_df, k_chunks=10, gap_rows=100, test_chunks=2)
        day_train, day_val, _ = split_day_k_chunks(day_train_all, k_chunks=8, gap_rows=100, test_chunks=1)

        tr_b = _tag_contiguous_blocks(day_train, csv_file.name)
        va_b = _tag_contiguous_blocks(day_val, csv_file.name)
        te_b = _tag_contiguous_blocks(day_test, csv_file.name)
        if subsample_frac < 1.0:
            tr_b = _subsample_blocks(tr_b, subsample_frac)
            va_b = _subsample_blocks(va_b, subsample_frac)
            te_b = _subsample_blocks(te_b, subsample_frac)

        train_frames.append(tr_b)
        val_frames.append(va_b)
        test_frames.append(te_b)

    full_train = pd.concat(train_frames, ignore_index=True)
    full_val = pd.concat(val_frames, ignore_index=True)
    full_test = pd.concat(test_frames, ignore_index=True)

    full_train.drop_duplicates(subset=cols, keep="first", inplace=True)
    full_train.reset_index(drop=True, inplace=True)
    full_val.drop_duplicates(subset=cols, keep="first", inplace=True)
    full_val.reset_index(drop=True, inplace=True)
    full_test.drop_duplicates(subset=cols, keep="first", inplace=True)
    full_test.reset_index(drop=True, inplace=True)

    full_val, _ = count_and_remove_cross_split_duplicates(full_train, full_val, cols)
    full_test, _ = count_and_remove_cross_split_duplicates(full_train, full_test, cols)
    full_test, _ = count_and_remove_cross_split_duplicates(full_val, full_test, cols)
    full_val.reset_index(drop=True, inplace=True)
    full_test.reset_index(drop=True, inplace=True)

    # Fit scaler strictly on train split only
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(full_train[cols].to_numpy(dtype=np.float32)).astype(np.float32)
    X_val_s = scaler.transform(full_val[cols].to_numpy(dtype=np.float32)).astype(np.float32)
    X_test_s = scaler.transform(full_test[cols].to_numpy(dtype=np.float32)).astype(np.float32)

    tr_idx, tr_y = build_lazy_host_window_indices(full_train, window_size=window_size)
    val_idx, val_y = build_lazy_host_window_indices(full_val, window_size=window_size)
    te_idx, te_y = build_lazy_host_window_indices(full_test, window_size=window_size)

    tr_idx, tr_y = cap_benign_train_windows(tr_idx, tr_y, max_benign=max_benign_train, seed=seed)

    syn_X = syn_mask = syn_y = None
    if use_smote:
        syn_X, syn_mask, syn_y = smote_minority_train_windows(
            X_train_s, tr_idx, tr_y, target_per_class=smote_target, seed=seed
        )

    train_ds = LazyHostSequenceDataset(X_train_s, tr_idx, tr_y, syn_X=syn_X, syn_mask=syn_mask, syn_y=syn_y)
    val_ds = LazyHostSequenceDataset(X_val_s, val_idx, val_y)
    test_ds = LazyHostSequenceDataset(X_test_s, te_idx, te_y)

    out = {
        "feature_columns": cols,
        "class_names": list(CIC7_CLASS_NAMES),
        "scaler": scaler,
        "y_train_all": full_train["label_int"].to_numpy(dtype=np.int64, copy=False),
        "train_ds": train_ds,
        "val_ds": val_ds,
        "test_ds": test_ds,
        "split_counts": {
            "train_real_windows": len(tr_idx),
            "train_smote_windows": int(train_ds.n_syn),
            "train_total_windows": len(train_ds),
            "val_windows": len(val_ds),
            "test_windows": len(test_ds),
        },
    }
    if return_test_meta:
        out["test_raw_features"] = full_test[cols].to_numpy(dtype=np.float32)
        out["test_source_ips"] = (
            full_test["Source IP"].astype(str).tolist()
            if "Source IP" in full_test.columns
            else ["0.0.0.0"] * len(full_test)
        )
    return out
