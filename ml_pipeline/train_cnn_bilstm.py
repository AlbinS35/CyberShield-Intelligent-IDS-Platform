"""
CPU-only CNN-BiLSTM training script for CyberShield Stage-2 temporal sequence detection.

Architecture:
  Conv1d(16, 64, k=3) + ReLU -> Conv1d(64, 64, k=3) + ReLU
  -> BiLSTM(hidden=64, 128-d out) -> masked mean pool over time -> Linear(128, 7)

Reuses loading, timestamp fix, dedupe, K-chunk splitting, and metric definitions
from eval_harness.py and seq_data.py without duplicating logic.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from eval_harness import CIC7_CLASS_NAMES  # noqa: E402
from seq_data import LazyHostSequenceDataset, prepare_sequence_datasets  # noqa: E402


class CNNBiLSTM(nn.Module):
    def __init__(self, in_features: int = 16, num_classes: int = 7):
        super().__init__()
        self.conv1 = nn.Conv1d(in_features, 64, kernel_size=3, padding=1)
        self.conv2 = nn.Conv1d(64, 64, kernel_size=3, padding=1)
        self.relu = nn.ReLU()
        self.bilstm = nn.LSTM(
            input_size=64,
            hidden_size=64,
            batch_first=True,
            bidirectional=True,
        )
        self.classifier = nn.Linear(128, num_classes)

    def forward(self, x: torch.Tensor, mask: torch.Tensor) -> torch.Tensor:
        # x: (B, W, 16), mask: (B, W)
        m = mask.unsqueeze(-1)
        h = (x * m).transpose(1, 2)  # (B, 16, W)
        h = self.relu(self.conv1(h))
        h = self.relu(self.conv2(h))
        h = h.transpose(1, 2) * m  # (B, W, 64), keep padded positions strictly zero
        seq_out, _ = self.bilstm(h)  # (B, W, 128)
        pooled = (seq_out * m).sum(dim=1) / m.sum(dim=1).clamp(min=1.0)
        return self.classifier(pooled)


def compute_eval_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: Sequence[str] = tuple(CIC7_CLASS_NAMES),
) -> Dict[str, Any]:
    """Compute RF-comparable metrics: macro-F1 (support >= 50 & > 0), per-class P/R/F1, FPR, CM."""
    n_classes = len(class_names)
    labels_all = list(range(n_classes))
    cm = confusion_matrix(y_true, y_pred, labels=labels_all)
    prec, rec, f1_arr, sup = precision_recall_fscore_support(
        y_true, y_pred, labels=labels_all, zero_division=0
    )

    sup_ge50_idx = [i for i, s in enumerate(sup) if int(s) >= 50]
    sup_gt0_idx = [i for i, s in enumerate(sup) if int(s) > 0]

    macro_f1_ge50 = float(np.mean([f1_arr[i] for i in sup_ge50_idx])) if sup_ge50_idx else 0.0
    macro_f1_gt0 = float(np.mean([f1_arr[i] for i in sup_gt0_idx])) if sup_gt0_idx else 0.0

    benign_total = int(np.sum(y_true == 0))
    benign_fp = int(np.sum((y_true == 0) & (y_pred != 0)))
    fpr = (benign_fp / benign_total) if benign_total > 0 else 0.0
    fpr_per_100k = round(fpr * 100000.0, 2)

    per_class = {
        class_names[i]: {
            "precision": round(float(prec[i]), 6),
            "recall": round(float(rec[i]), 6),
            "f1": round(float(f1_arr[i]), 6),
            "support": int(sup[i]),
            "included_ge_50": int(sup[i]) >= 50,
        }
        for i in labels_all
    }
    return {
        "macro_f1": round(macro_f1_ge50, 6),
        "macro_f1_support_ge_50": round(macro_f1_ge50, 6),
        "macro_f1_all_supported": round(macro_f1_gt0, 6),
        "excluded_lt_50": [class_names[i] for i, s in enumerate(sup) if int(s) < 50],
        "fpr": round(fpr, 6),
        "fpr_per_100k_benign": fpr_per_100k,
        "benign_total": benign_total,
        "benign_wrongly_flagged": benign_fp,
        "per_class": per_class,
        "confusion_matrix": cm.tolist(),
    }


@torch.no_grad()
def predict_dataset(
    model: nn.Module,
    ds: LazyHostSequenceDataset,
    batch_size: int = 1024,
) -> tuple[np.ndarray, np.ndarray]:
    model.eval()
    n = len(ds)
    preds_all: List[np.ndarray] = []
    targets_all: List[np.ndarray] = []
    for start in range(0, n, batch_size):
        idx = np.arange(start, min(start + batch_size, n))
        xb, mb, yb = ds.get_batch(idx)
        logits = model(xb, mb)
        preds_all.append(torch.argmax(logits, dim=1).numpy())
        targets_all.append(yb.numpy())
    if not preds_all:
        return np.empty((0,), dtype=np.int64), np.empty((0,), dtype=np.int64)
    return np.concatenate(targets_all), np.concatenate(preds_all)


def train_and_evaluate(
    data_dir: str,
    seed: int = 42,
    epochs: int = 15,
    batch_size: int = 512,
    lr: float = 1e-3,
    patience: int = 4,
    threads: int = 4,
    subsample_frac: float = 1.0,
    max_benign_train: int = 200_000,
    smote_target: int = 5000,
    use_class_weights: bool = False,
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    t_total0 = time.perf_counter()
    torch.set_num_threads(max(1, int(threads)))
    torch.manual_seed(seed)
    np.random.seed(seed)

    t_data0 = time.perf_counter()
    prep = prepare_sequence_datasets(
        data_dir=data_dir,
        window_size=10,
        subsample_frac=subsample_frac,
        seed=seed,
        max_benign_train=max_benign_train,
        use_smote=not use_class_weights,
        smote_target=smote_target,
    )
    data_seconds = round(time.perf_counter() - t_data0, 2)

    train_ds: LazyHostSequenceDataset = prep["train_ds"]
    val_ds: LazyHostSequenceDataset = prep["val_ds"]
    test_ds: LazyHostSequenceDataset = prep["test_ds"]
    class_names = prep["class_names"]

    n_classes = len(class_names)
    model = CNNBiLSTM(in_features=len(prep["feature_columns"]), num_classes=n_classes)

    if use_class_weights:
        y_all = train_ds.all_labels()
        counts = np.bincount(y_all, minlength=n_classes).astype(np.float64)
        active = counts > 0
        raw_w = np.ones(n_classes, dtype=np.float32)
        if active.any():
            n_tot = counts.sum()
            n_act = active.sum()
            raw_w[active] = np.clip(n_tot / (n_act * counts[active]), 0.1, 50.0).astype(np.float32)
        criterion = nn.CrossEntropyLoss(weight=torch.from_numpy(raw_w))
    else:
        criterion = nn.CrossEntropyLoss()

    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    rng = np.random.default_rng(seed)
    n_train = len(train_ds)

    best_val_f1 = -1.0
    best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}
    best_epoch = 0
    epochs_no_improve = 0
    history: List[Dict[str, Any]] = []

    t_train0 = time.perf_counter()
    for epoch in range(1, epochs + 1):
        model.train()
        perm = rng.permutation(n_train)
        running_loss = 0.0
        steps = 0
        for start in range(0, n_train, batch_size):
            batch_ids = perm[start : start + batch_size]
            xb, mb, yb = train_ds.get_batch(batch_ids)
            optimizer.zero_grad()
            logits = model(xb, mb)
            loss = criterion(logits, yb)
            loss.backward()
            optimizer.step()
            running_loss += float(loss.item())
            steps += 1

        yv_true, yv_pred = predict_dataset(model, val_ds, batch_size=1024)
        val_metrics = compute_eval_metrics(yv_true, yv_pred, class_names=class_names)
        val_f1 = val_metrics["macro_f1"]
        avg_loss = round(running_loss / max(1, steps), 5)
        history.append({"epoch": epoch, "train_loss": avg_loss, "val_macro_f1": val_f1})

        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_epoch = epoch
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}
            epochs_no_improve = 0
        else:
            epochs_no_improve += 1
            if epochs_no_improve >= patience:
                break

    train_seconds = round(time.perf_counter() - t_train0, 2)
    model.load_state_dict(best_state)

    yt_true, yt_pred = predict_dataset(model, test_ds, batch_size=1024)
    test_metrics = compute_eval_metrics(yt_true, yt_pred, class_names=class_names)

    run_id = datetime.now(timezone.utc).strftime("cnn_bilstm_%Y%m%dT%H%M%SZ")
    results_root = Path(output_dir) if output_dir else (ML_DIR / "results")
    artifacts_dir = results_root / "artifacts"
    results_root.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    weights_path = artifacts_dir / f"{run_id}_seed{seed}.pt"
    torch.save({
        "model_state_dict": best_state,
        "feature_columns": prep["feature_columns"],
        "class_names": class_names,
        "window_size": 10,
        "seed": seed,
        "best_epoch": best_epoch,
    }, weights_path)

    total_seconds = round(time.perf_counter() - t_total0, 2)
    summary = {
        "run_id": run_id,
        "model": "CNNBiLSTM",
        "device": "cpu",
        "seed": seed,
        "epochs_requested": epochs,
        "best_epoch": best_epoch,
        "best_val_macro_f1": best_val_f1,
        "use_class_weights": bool(use_class_weights),
        "smote_enabled": not use_class_weights,
        "smote_target": smote_target if not use_class_weights else None,
        "subsample_frac": subsample_frac,
        "threads": threads,
        "split_counts": prep["split_counts"],
        "timing_seconds": {
            "data_prep": data_seconds,
            "training_and_val": train_seconds,
            "total": total_seconds,
        },
        "history": history,
        "test_metrics": test_metrics,
        "weights_path": str(weights_path),
    }

    json_path = results_root / f"{run_id}_seed{seed}.json"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    summary["json_path"] = str(json_path)
    return summary


def main():
    parser = argparse.ArgumentParser(description="Train Stage-2 CNN-BiLSTM on host flow windows (CPU)")
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--epochs", type=int, default=15)
    parser.add_argument("--batch-size", type=int, default=512)
    parser.add_argument("--lr", type=float, default=1e-3)
    parser.add_argument("--patience", type=int, default=4)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--subsample-frac", type=float, default=1.0)
    parser.add_argument("--max-benign-train", type=int, default=200000)
    parser.add_argument("--smote-target", type=int, default=5000)
    parser.add_argument("--class-weights", action="store_true")
    parser.add_argument("--output-dir", default=None)
    args = parser.parse_args()

    res = train_and_evaluate(
        data_dir=args.data_dir,
        seed=args.seed,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        patience=args.patience,
        threads=args.threads,
        subsample_frac=args.subsample_frac,
        max_benign_train=args.max_benign_train,
        smote_target=args.smote_target,
        use_class_weights=args.class_weights,
        output_dir=args.output_dir,
    )
    tm = res["test_metrics"]
    print(
        f"CNN-BiLSTM seed={res['seed']} best_epoch={res['best_epoch']} "
        f"val_macro_f1={res['best_val_macro_f1']:.4f} | "
        f"test_macro_f1(sup>=50)={tm['macro_f1_support_ge_50']:.4f} "
        f"test_macro_f1(sup>0)={tm['macro_f1_all_supported']:.4f} | "
        f"FPR={tm['fpr']*100:.3f}% ({tm['fpr_per_100k_benign']}/100k benign) | "
        f"time={res['timing_seconds']['total']:.2f}s"
    )
    for cname, st in tm["per_class"].items():
        flag = "" if st["included_ge_50"] else " [excluded <50]"
        print(f"  {cname:30s} sup={st['support']:6d} P={st['precision']:.4f} R={st['recall']:.4f} F1={st['f1']:.4f}{flag}")
    print(f"Saved metrics JSON: {res['json_path']}")


if __name__ == "__main__":
    main()
