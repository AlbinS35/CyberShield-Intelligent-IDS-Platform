"""Gradio ONNX demonstration on synthetic flow windows for Hugging Face Spaces."""

from __future__ import annotations

import json
from pathlib import Path

import gradio as gr
import numpy as np
import onnxruntime as ort

BASE_DIR = Path(__file__).resolve().parent
FALLBACK_MODEL_DIR = BASE_DIR.parent / "backend" / "detection" / "core_ml" / "model_bin"


def _resolve_asset(filename: str) -> Path:
    local = BASE_DIR / filename
    if local.exists():
        return local
    fallback = FALLBACK_MODEL_DIR / filename
    if fallback.exists():
        return fallback
    raise FileNotFoundError(
        f"Missing required artifact '{filename}'. Copy it from backend/detection/core_ml/model_bin/."
    )


CONFIG = json.loads(_resolve_asset("cascade_config.json").read_text(encoding="utf-8"))
ONNX_PATH = _resolve_asset(CONFIG.get("onnx_file", "cnn_bilstm_seed43.onnx"))
SESSION = ort.InferenceSession(str(ONNX_PATH), providers=["CPUExecutionProvider"])

CLASS_NAMES = CONFIG["cic7_display_names"]
FEATURE_NAMES = CONFIG["feature_order"]
WINDOW_SIZE = int(CONFIG.get("window_size", 10))
SCALER_MEAN = np.asarray(CONFIG["scaler_mean"], dtype=np.float32)
SCALER_STD = np.where(
    np.asarray(CONFIG["scaler_std"], dtype=np.float32) == 0.0,
    1.0,
    np.asarray(CONFIG["scaler_std"], dtype=np.float32),
)


def _synthetic_window(profile_name: str, intensity: float) -> tuple[np.ndarray, np.ndarray]:
    """Generate a deterministic, purely synthetic 10x16 host flow window in code (no dataset rows)."""
    window = np.zeros((WINDOW_SIZE, len(FEATURE_NAMES)), dtype=np.float32)
    mask = np.ones((WINDOW_SIZE,), dtype=np.float32)

    if profile_name == "Synthetic Benign Flow Pattern":
        base = np.array(
            [120000.0, 6.0, 5.0, 520.0, 2400.0, 86.0, 480.0, 24333.0, 91.6, 0.0, 0.0, 0.0, 0.2, 0.6, 0.0, 0.83],
            dtype=np.float32,
        )
        for t in range(WINDOW_SIZE):
            window[t] = base * (1.0 + 0.02 * t * intensity)
    elif profile_name == "Synthetic PortScan Burst Pattern":
        base = np.array(
            [45.0, 1.0, 1.0, 40.0, 40.0, 40.0, 40.0, 1777777.0, 44444.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 1.0],
            dtype=np.float32,
        )
        for t in range(WINDOW_SIZE):
            window[t] = base * (1.0 + 0.05 * intensity)
    else:
        # Synthetic DoS Flood Pattern
        base = np.array(
            [95000000.0, 8.0, 1.0, 480.0, 40.0, 60.0, 40.0, 5.5, 0.1, 0.0, 1.0, 0.0, 0.8, 0.2, 0.0, 0.12],
            dtype=np.float32,
        )
        for t in range(WINDOW_SIZE):
            window[t] = base * (0.8 + 0.1 * intensity)

    return window, mask


def score_synthetic_sample(profile_name: str, intensity: float) -> tuple[dict[str, float], str]:
    raw_window, mask = _synthetic_window(profile_name, float(intensity))
    scaled = (raw_window - SCALER_MEAN) / SCALER_STD
    logits = SESSION.run(
        ["logits"],
        {
            "window": scaled[np.newaxis, :, :].astype(np.float32),
            "mask": mask[np.newaxis, :].astype(np.float32),
        },
    )[0][0]

    shifted = logits - np.max(logits)
    probs = np.exp(shifted) / np.sum(np.exp(shifted))
    prob_dict = {name: float(probs[i]) for i, name in enumerate(CLASS_NAMES)}
    top_idx = int(np.argmax(probs))
    summary = (
        f"Demo prediction on synthetic '{profile_name}' (intensity={intensity:.1f}): "
        f"{CLASS_NAMES[top_idx]} ({probs[top_idx] * 100:.2f}%)"
    )
    return prob_dict, summary


with gr.Blocks(title="CyberShield Stage-2 ONNX Demo (Synthetic Input)") as demo:
    gr.Markdown(
        "# CyberShield Stage-2 CNN-BiLSTM ONNX Demo\n"
        "> **Demo on synthetic input — not a security product.**  \n"
        "> Runs purely on in-code synthetic host-window patterns (no real network traffic or dataset rows)."
    )
    with gr.Row():
        profile_input = gr.Dropdown(
            choices=[
                "Synthetic Benign Flow Pattern",
                "Synthetic PortScan Burst Pattern",
                "Synthetic DoS Flood Pattern",
            ],
            value="Synthetic Benign Flow Pattern",
            label="Synthetic Flow Profile",
        )
        intensity_input = gr.Slider(minimum=0.5, maximum=2.0, value=1.0, step=0.1, label="Synthetic Scale Factor")

    run_btn = gr.Button("Run Synthetic ONNX Inference", variant="primary")
    probs_output = gr.Label(num_top_classes=7, label="Predicted Family Probabilities")
    summary_output = gr.Textbox(label="Demo Summary", interactive=False)

    run_btn.click(
        fn=score_synthetic_sample,
        inputs=[profile_input, intensity_input],
        outputs=[probs_output, summary_output],
    )


if __name__ == "__main__":
    demo.launch()
