"""
Generate cascade_config.json for the exported seed-43 ONNX CNN-BiLSTM model.

Cheapest leakage-free approach:
  1. Reuse validated thresholds (t1, t2) and Policy 2 routed-class set R for seed 43
     from the latest ml_pipeline/results/cascade_*.json (avoids re-running 3-seed RF+CNN).
  2. Reuse seq_data.prepare_sequence_datasets(..., use_smote=False) to obtain the
     exact train-split StandardScaler (mean, scale/std) matching CNN-BiLSTM training.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ML_DIR = Path(__file__).resolve().parent
REPO_ROOT = ML_DIR.parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from seq_data import SURICATA16_MANIFEST_PATH, prepare_sequence_datasets  # noqa: E402


def _latest_cascade_json(results_dir: Path) -> Path:
    files = sorted(results_dir.glob("cascade_*.json"))
    if not files:
        raise FileNotFoundError(
            f"No cascade_*.json found under {results_dir}; run eval_cascade.py first."
        )
    return files[-1]


def build_cascade_config(
    data_dir: str,
    onnx_manifest_path: Path,
    cascade_json_path: Path,
    output_path: Path,
    copy_onnx_to_dir: Path | None = None,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    onnx_manifest = json.loads(onnx_manifest_path.read_text(encoding="utf-8"))
    cascade_res = json.loads(cascade_json_path.read_text(encoding="utf-8"))
    rf_manifest = json.loads(SURICATA16_MANIFEST_PATH.read_text(encoding="utf-8"))

    target_seed = int(onnx_manifest["source_seed"])
    window_size = int(onnx_manifest["window_size"])
    seed_entry = next(
        (sr for sr in cascade_res.get("seed_runs", []) if int(sr["seed"]) == target_seed),
        None,
    )
    if seed_entry is None:
        raise ValueError(
            f"Seed {target_seed} not found in {cascade_json_path.name}"
        )

    prep = prepare_sequence_datasets(
        data_dir=data_dir,
        window_size=window_size,
        subsample_frac=1.0,
        seed=target_seed,
        use_smote=False,
    )
    scaler = prep["scaler"]
    class_order: List[str] = list(rf_manifest["classes"])
    feature_order: List[str] = list(rf_manifest["features"])

    if len(feature_order) != len(scaler.mean_) or len(feature_order) != len(scaler.scale_):
        raise RuntimeError(
            f"Feature count mismatch: manifest={len(feature_order)} vs scaler={len(scaler.mean_)}"
        )

    r_indices = [int(i) for i in seed_entry["policy2_route_R_indices"]]
    r_classes_canonical = [class_order[i] for i in r_indices]

    cfg: Dict[str, Any] = {
        "version": "v1.0-stage2-cascade-seed43",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_seed": target_seed,
        "source_cascade_run_id": cascade_res["run_id"],
        "onnx_manifest": onnx_manifest_path.name,
        "onnx_file": onnx_manifest["onnx_file"],
        "onnx_sha256": onnx_manifest["onnx_sha256"],
        "window_size": window_size,
        "buffer_history_len": window_size - 1,
        "buffer_ttl_seconds": 600,
        "class_order": class_order,
        "cic7_display_names": list(onnx_manifest["class_names"]),
        "feature_order": feature_order,
        "csv_feature_columns": list(onnx_manifest["feature_columns"]),
        "scaler_mean": [float(v) for v in scaler.mean_],
        "scaler_std": [float(v if v != 0.0 else 1.0) for v in scaler.scale_],
        "policy1": {
            "rf_accept_classes": ["BENIGN", "DOS_DDOS", "BRUTEFORCE"],
            "threshold": float(seed_entry["best_cascade_threshold"]),
        },
        "policy2": {
            "margin": float(seed_entry.get("policy2_margin", 0.05)),
            "threshold": float(seed_entry["best_cascade2_threshold"]),
            "routed_class_indices": r_indices,
            "routed_classes": r_classes_canonical,
            "routed_class_display_names": list(seed_entry["policy2_route_R_names"]),
        },
        "default_policy": "policy1",
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    if copy_onnx_to_dir is not None:
        copy_onnx_to_dir.mkdir(parents=True, exist_ok=True)
        src_onnx = onnx_manifest_path.parent / onnx_manifest["onnx_file"]
        shutil.copy2(src_onnx, copy_onnx_to_dir / onnx_manifest["onnx_file"])
        shutil.copy2(onnx_manifest_path, copy_onnx_to_dir / onnx_manifest_path.name)

    return cfg


def main():
    parser = argparse.ArgumentParser(description="Export cascade_config.json for seed-43 ONNX runtime")
    parser.add_argument("--data-dir", default="ml_pipeline/data/MachineLearningCVE/TrafficLabelling")
    parser.add_argument(
        "--onnx-manifest",
        default="ml_pipeline/results/artifacts/cnn_bilstm_onnx_manifest.json",
    )
    parser.add_argument("--cascade-json", default=None)
    parser.add_argument(
        "--output",
        default="backend/detection/core_ml/model_bin/cascade_config.json",
    )
    parser.add_argument(
        "--copy-to-model-bin",
        default="backend/detection/core_ml/model_bin",
        help="Copy .onnx and its manifest into backend model_bin/",
    )
    args = parser.parse_args()

    cascade_path = (
        Path(args.cascade_json)
        if args.cascade_json
        else _latest_cascade_json(ML_DIR / "results")
    )
    copy_dir = Path(args.copy_to_model_bin) if args.copy_to_model_bin else None
    cfg = build_cascade_config(
        data_dir=args.data_dir,
        onnx_manifest_path=Path(args.onnx_manifest),
        cascade_json_path=cascade_path,
        output_path=Path(args.output),
        copy_onnx_to_dir=copy_dir,
    )
    print(
        f"Exported cascade_config.json (seed={cfg['source_seed']}, W={cfg['window_size']}, "
        f"p1_t={cfg['policy1']['threshold']}, p2_t={cfg['policy2']['threshold']}, "
        f"R={cfg['policy2']['routed_classes']}) in {cfg['elapsed_seconds']}s"
    )


if __name__ == "__main__":
    main()
