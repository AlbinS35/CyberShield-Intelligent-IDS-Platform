"""
Export the best validation-selected CNN-BiLSTM checkpoint to ONNX (opset 17),
verify numerical parity (< 1e-4 max abs diff on 1000 test windows), measure
single-window CPU latency (p50/p95 over 500 runs), and write a committed JSON
manifest containing the SHA-256 of the untracked .onnx artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import onnx
import onnxruntime as ort
import torch

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from seq_data import prepare_sequence_datasets  # noqa: E402
from train_cnn_bilstm import CNNBiLSTM  # noqa: E402


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def select_best_val_checkpoint(results_dir: Path) -> Dict[str, Any]:
    """
    Pick the full-dataset CNN-BiLSTM run with the highest validation macro-F1.
    Never inspects test_metrics.
    """
    candidates: List[Dict[str, Any]] = []
    for jp in sorted(results_dir.glob("cnn_bilstm_*.json")):
        data = json.loads(jp.read_text(encoding="utf-8"))
        if float(data.get("subsample_frac", 0.0)) < 1.0:
            continue
        wp = Path(data.get("weights_path", ""))
        if not wp.is_absolute():
            wp = results_dir.parent.parent / wp
        if not wp.exists():
            # Fallback to artifacts/ under results_dir by run_id and seed
            wp = results_dir / "artifacts" / f"{data['run_id']}_seed{data['seed']}.pt"
        if not wp.exists():
            continue
        candidates.append({
            "json_path": jp,
            "weights_path": wp,
            "run_id": data["run_id"],
            "seed": int(data["seed"]),
            "best_epoch": int(data["best_epoch"]),
            "best_val_macro_f1": float(data["best_val_macro_f1"]),
            "use_class_weights": bool(data.get("use_class_weights", False)),
        })
    if not candidates:
        raise FileNotFoundError(f"No full-run cnn_bilstm_*.json/.pt checkpoints found in {results_dir}")
    # Strictly select by highest best_val_macro_f1
    candidates.sort(key=lambda c: c["best_val_macro_f1"], reverse=True)
    return candidates[0]


def export_model_to_onnx(
    weights_path: Path,
    onnx_path: Path,
    opset: int = 17,
) -> Tuple[CNNBiLSTM, Dict[str, Any]]:
    ckpt = torch.load(weights_path, map_location="cpu", weights_only=True)
    feature_columns = ckpt["feature_columns"]
    class_names = ckpt["class_names"]
    window_size = int(ckpt.get("window_size", 10))

    model = CNNBiLSTM(in_features=len(feature_columns), num_classes=len(class_names))
    model.load_state_dict(ckpt["model_state_dict"])
    model.eval()

    dummy_win = torch.randn(2, window_size, len(feature_columns), dtype=torch.float32)
    dummy_mask = torch.ones(2, window_size, dtype=torch.float32)

    onnx_path.parent.mkdir(parents=True, exist_ok=True)
    torch.onnx.export(
        model,
        (dummy_win, dummy_mask),
        str(onnx_path),
        export_params=True,
        opset_version=opset,
        do_constant_folding=True,
        input_names=["window", "mask"],
        output_names=["logits"],
        dynamic_axes={
            "window": {0: "batch"},
            "mask": {0: "batch"},
            "logits": {0: "batch"},
        },
        dynamo=False,
    )
    onnx_model = onnx.load(str(onnx_path))
    onnx.checker.check_model(onnx_model)
    return model, {
        "feature_columns": feature_columns,
        "class_names": class_names,
        "window_size": window_size,
        "seed": int(ckpt.get("seed", -1)),
        "best_epoch": int(ckpt.get("best_epoch", -1)),
    }


def make_ort_session(onnx_path: Path, threads: int = 1) -> ort.InferenceSession:
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = max(1, int(threads))
    opts.inter_op_num_threads = 1
    return ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])


def verify_parity_and_benchmark(
    pt_model: CNNBiLSTM,
    onnx_path: Path,
    windows_np: np.ndarray,
    masks_np: np.ndarray,
    latency_runs: int = 500,
    threads: int = 1,
) -> Dict[str, Any]:
    pt_model.eval()
    sess = make_ort_session(onnx_path, threads=threads)

    with torch.no_grad():
        pt_logits = pt_model(
            torch.from_numpy(windows_np),
            torch.from_numpy(masks_np),
        ).numpy()

    ort_logits = sess.run(
        ["logits"],
        {"window": windows_np.astype(np.float32, copy=False), "mask": masks_np.astype(np.float32, copy=False)},
    )[0]
    max_abs_diff = float(np.max(np.abs(pt_logits - ort_logits)))
    mean_abs_diff = float(np.mean(np.abs(pt_logits - ort_logits)))
    argmax_match = float(np.mean(np.argmax(pt_logits, axis=1) == np.argmax(ort_logits, axis=1)))

    # Also verify dynamic batch axis works for batch=1 and batch=17
    for b in (1, min(17, len(windows_np))):
        out_b = sess.run(["logits"], {"window": windows_np[:b], "mask": masks_np[:b]})[0]
        if out_b.shape[0] != b:
            raise RuntimeError(f"Dynamic batch mismatch: expected {b}, got {out_b.shape[0]}")

    # Single-window CPU latency over 500 runs (after warm-up)
    w1 = windows_np[:1].astype(np.float32, copy=False)
    m1 = masks_np[:1].astype(np.float32, copy=False)
    for _ in range(25):
        sess.run(["logits"], {"window": w1, "mask": m1})

    lat_ms: List[float] = []
    n_avail = len(windows_np)
    for i in range(latency_runs):
        idx = i % n_avail
        wi = windows_np[idx : idx + 1].astype(np.float32, copy=False)
        mi = masks_np[idx : idx + 1].astype(np.float32, copy=False)
        t0 = time.perf_counter()
        sess.run(["logits"], {"window": wi, "mask": mi})
        lat_ms.append((time.perf_counter() - t0) * 1000.0)

    ordered = sorted(lat_ms)
    p50 = float(statistics.median(ordered))
    p95 = float(ordered[min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))])
    mean_ms = float(statistics.mean(ordered))
    return {
        "parity_windows": int(len(windows_np)),
        "max_abs_diff": max_abs_diff,
        "mean_abs_diff": mean_abs_diff,
        "argmax_match_rate": argmax_match,
        "parity_passed": bool(max_abs_diff < 1e-4),
        "latency_runs": int(latency_runs),
        "ort_threads": int(threads),
        "single_p50_ms": round(p50, 4),
        "single_p95_ms": round(p95, 4),
        "single_mean_ms": round(mean_ms, 4),
    }


def main():
    parser = argparse.ArgumentParser(description="Export best-val CNN-BiLSTM checkpoint to ONNX and verify parity")
    parser.add_argument("--data-dir", default="ml_pipeline/data/MachineLearningCVE/TrafficLabelling")
    parser.add_argument("--results-dir", default="ml_pipeline/results")
    parser.add_argument("--checkpoint", default=None, help="Optional explicit .pt path (defaults to highest val macro-F1)")
    parser.add_argument("--onnx-out", default=None)
    parser.add_argument("--manifest-out", default=None)
    parser.add_argument("--opset", type=int, default=17)
    parser.add_argument("--parity-windows", type=int, default=1000)
    parser.add_argument("--latency-runs", type=int, default=500)
    parser.add_argument("--threads", type=int, default=1)
    args = parser.parse_args()

    results_dir = Path(args.results_dir)
    if args.checkpoint:
        weights_path = Path(args.checkpoint)
        sel = {
            "weights_path": weights_path,
            "run_id": weights_path.stem,
            "seed": None,
            "best_val_macro_f1": None,
            "best_epoch": None,
        }
    else:
        sel = select_best_val_checkpoint(results_dir)
        weights_path = sel["weights_path"]

    artifacts_dir = results_dir / "artifacts"
    seed_tag = f"seed{sel['seed']}" if sel["seed"] is not None else "custom"
    onnx_path = Path(args.onnx_out) if args.onnx_out else (artifacts_dir / f"cnn_bilstm_{seed_tag}.onnx")
    manifest_path = (
        Path(args.manifest_out)
        if args.manifest_out
        else (artifacts_dir / "cnn_bilstm_onnx_manifest.json")
    )

    torch.set_num_threads(max(1, int(args.threads)))
    pt_model, meta = export_model_to_onnx(weights_path, onnx_path, opset=args.opset)

    # Load 1000 strided real test windows across the split for parity & latency benchmark
    prep = prepare_sequence_datasets(
        data_dir=args.data_dir,
        window_size=meta["window_size"],
        subsample_frac=1.0,
        seed=42,
        use_smote=False,
    )
    test_ds = prep["test_ds"]
    n_test = len(test_ds)
    n_sample = min(args.parity_windows, n_test)
    sample_idx = np.linspace(0, n_test - 1, num=n_sample, dtype=np.int64)
    xb, mb, _yb = test_ds.get_batch(sample_idx)
    windows_np = xb.numpy()
    masks_np = mb.numpy()

    bench = verify_parity_and_benchmark(
        pt_model,
        onnx_path,
        windows_np,
        masks_np,
        latency_runs=args.latency_runs,
        threads=args.threads,
    )
    if not bench["parity_passed"]:
        raise RuntimeError(
            f"ONNX parity check FAILED: max_abs_diff={bench['max_abs_diff']:.6e} >= 1e-4"
        )

    size_bytes = onnx_path.stat().st_size
    onnx_sha256 = compute_sha256(onnx_path)
    manifest = {
        "exported_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_run_id": sel["run_id"],
        "source_seed": meta["seed"],
        "source_best_epoch": meta["best_epoch"],
        "selection_criterion": "highest_val_macro_f1",
        "source_val_macro_f1": sel["best_val_macro_f1"],
        "onnx_file": onnx_path.name,
        "onnx_sha256": onnx_sha256,
        "onnx_size_bytes": int(size_bytes),
        "onnx_size_kb": round(size_bytes / 1024.0, 2),
        "opset_version": int(args.opset),
        "dynamic_axes": {"window": [0], "mask": [0], "logits": [0]},
        "window_size": meta["window_size"],
        "feature_columns": meta["feature_columns"],
        "class_names": meta["class_names"],
        "parity": {
            "windows": bench["parity_windows"],
            "max_abs_diff": bench["max_abs_diff"],
            "mean_abs_diff": bench["mean_abs_diff"],
            "argmax_match_rate": bench["argmax_match_rate"],
            "passed_lt_1e4": bench["parity_passed"],
        },
        "latency_cpu": {
            "runs": bench["latency_runs"],
            "ort_threads": bench["ort_threads"],
            "single_p50_ms": bench["single_p50_ms"],
            "single_p95_ms": bench["single_p95_ms"],
            "single_mean_ms": bench["single_mean_ms"],
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print(
        f"Selected: {sel['run_id']} seed={meta['seed']} val_macro_f1={sel['best_val_macro_f1']:.6f}"
    )
    print(
        f"ONNX: {onnx_path} ({manifest['onnx_size_kb']} KB, {size_bytes} B) sha256={onnx_sha256}"
    )
    print(
        f"Parity ({bench['parity_windows']} test windows): max_abs_diff={bench['max_abs_diff']:.3e} "
        f"(< 1e-4: {bench['parity_passed']}), argmax_match={bench['argmax_match_rate']:.6f}"
    )
    print(
        f"CPU ORT Latency ({bench['latency_runs']} runs, threads={bench['ort_threads']}): "
        f"p50={bench['single_p50_ms']:.4f} ms, p95={bench['single_p95_ms']:.4f} ms, mean={bench['single_mean_ms']:.4f} ms"
    )
    print(f"Manifest saved: {manifest_path}")


if __name__ == "__main__":
    main()
