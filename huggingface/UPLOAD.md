# Manual Hugging Face Upload Instructions

Note: `*.onnx` binaries are excluded from this Git repository via `.gitignore`. Copy `cnn_bilstm_seed43.onnx` from `backend/detection/core_ml/model_bin/` when preparing your Hugging Face upload.

## 1. Create the Hugging Face Model Repository

1. Sign in at [huggingface.co](https://huggingface.co) and click **New Model**.
2. Name it e.g. `cybershield-phase2-ids`, choose visibility, and confirm the license before flipping `license: TODO-confirm` in `README.md`.
3. Create a temporary staging folder and copy:
   - `huggingface/README.md`
   - `huggingface/MANIFEST.json`
   - `backend/detection/core_ml/model_bin/cnn_bilstm_seed43.onnx`
   - `backend/detection/core_ml/model_bin/cascade_config.json`
   - `backend/detection/core_ml/model_bin/suricata16_manifest.json`
   - `backend/detection/core_ml/model_bin/suricata16_rf_model.pkl`
   - `backend/detection/core_ml/model_bin/suricata16_scaler.pkl`
4. Verify SHA-256 checksums match `MANIFEST.json` before uploading (`Get-FileHash <file> -Algorithm SHA256` on Windows PowerShell).
5. Upload the staging folder via the Hugging Face web UI or locally via `hf auth login` + `hf upload <your-username>/cybershield-phase2-ids .`.

## 2. Create the Gradio Demo Space

1. Click **New Space**, choose **Gradio** SDK (Python 3.12), and name it e.g. `cybershield-onnx-demo`.
2. Copy into the Space repository:
   - `huggingface/app.py`
   - `huggingface/requirements.txt`
   - `huggingface/README.md` (with Space SDK front matter if hosting Space + card together)
   - `backend/detection/core_ml/model_bin/cascade_config.json`
   - `backend/detection/core_ml/model_bin/cnn_bilstm_seed43.onnx`
3. Verify `Get-FileHash cnn_bilstm_seed43.onnx -Algorithm SHA256` equals `fdbf23ee3ae8b38b83a6ea129cb57d7ac203bbe5219e606ee9f83dc2e69f439f` before committing to the Space.
4. Confirm the Space builds cleanly and shows the banner `"Demo on synthetic input — not a security product."`
