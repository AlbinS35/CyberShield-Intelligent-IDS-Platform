---
license: TODO-confirm
tags:
  - intrusion-detection
  - network-security
  - random-forest
  - cnn-bilstm
  - onnx
  - explainable-ai
datasets:
  - CIC-IDS2017
library_name: onnxruntime
---

# CyberShield Phase 2 Models (Suricata16 Random Forest + CNN-BiLSTM ONNX)

> **Research & Educational Prototype — NOT a standalone production IDS.**  
> **Safety Note:** Within the CyberShield platform, automated IP containment is strictly controlled by a deterministic gate (`severity` in `{HIGH, CRITICAL}`, `confidence >= 0.85`, class in `AUTO_CONTAIN_CLASSES`, plus RFC1918/allowlist/platform-IP guards). Models published in this package are **never** used for autonomous blocking without that gate.

## Intended Use

This model package provides the trained machine learning artifacts and reproducibility metrics for **CyberShield**, an academic intrusion detection, response, and digital forensics platform evaluated for small and mid-sized organisations. It is intended for research reproduction, ablation benchmarking, and supervised educational demonstrations—not drop-in commercial perimeter protection.

## Models

1. **Stage 1 — `suricata16` Random Forest (`suricata16_rf_model.pkl`, `suricata16_manifest.json`)**
   - Version: `v3.0-suricata16` (`n_estimators: 50`, trained `2026-12-10` on `CIC-IDS2017`).
   - Uses 16 flow features derivable from live Suricata telemetry (`flow_duration`, `fwd_packets`, `bwd_packets`, `src_bytes`, `dst_bytes`, `fwd_pkt_len_mean`, `bwd_pkt_len_mean`, `flow_bytes_s`, `flow_packets_s`, `fin_flag_count`, `syn_flag_count`, `rst_flag_count`, `psh_flag_count`, `ack_flag_count`, `urg_flag_count`, `down_up_ratio`).
   - 7 classes (`cic7`): `BENIGN`, `DOS_DDOS`, `PORTSCAN`, `BRUTEFORCE`, `WEBATTACK`, `BOT`, `INFILTRATION`.

2. **Stage 2 — CNN-BiLSTM Sequence Model (`cnn_bilstm_seed43.onnx`, `cnn_bilstm_onnx_manifest.json`)**
   - PyTorch CNN-BiLSTM trained on per-host sliding windows (`window_size: 10`, standardized using training-split statistics in `cascade_config.json`) and exported to ONNX (`opset_version: 17`, `327.69 KB`).
   - Exported checkpoint selected strictly by validation score: Seed `43`, Epoch `13`, `source_val_macro_f1: 0.813977`.
   - PyTorch vs ONNX Runtime parity (`1000` test windows): `max_abs_diff = 8.58e-06` (`< 1e-4`), `argmax_match_rate = 1.0`.

## Training Data and Splits

- **Dataset:** CIC-IDS2017 (`TrafficLabelling` CSVs), mapped into 7 traffic families: `Benign`, `DoS/DDoS`, `PortScan`, `BruteForce`, `WebAttack`, `Bot`, and `Infiltration/Heartbleed/Other`.
- **Leakage-Aware Splitting:** Each capture day is split chronologically into `K=10` contiguous chunks with boundary gap rows dropped (`gap=100 rows/boundary` in standalone RF evaluation; `0` shared train/test exact-feature duplicates).
- **Class Imbalance:** Training-fold-only capped SMOTE rebalancing (validation and test splits remain at natural class proportions).

## Results

All tables below are copied verbatim from `ml_pipeline/results/cascade_20261212T110316Z.md` and `ml_pipeline/results/eval_20261211T043434Z.md`.

> **Variance Note:** Reported `+/-` figures reflect model training seed variance (`[42, 43, 44]`) on **one fixed chronological split** (`346,706` test flows in the cascade evaluation), not cross-split variance.

### Cascade & Baseline Strategies (3 Seeds: `[42, 43, 44]`, `346,706` Test Flows)

| Strategy | Macro-F1 (sup>=50) | FPR / 100k Benign | CNN Fraction | Est. Mean Latency (ms) |
| :--- | :---: | :---: | :---: | :---: |
| `(A) RF Alone (argmax)` | 0.6969 +/- 0.0004 | 1114.5 +/- 3.1 | 0.0000 +/- 0.0000 | 7.7997 +/- 0.0000 |
| `(B) CNN-BiLSTM Alone` | 0.7540 +/- 0.0117 | 474.3 +/- 140.0 | 1.0000 +/- 0.0000 | 0.2090 +/- 0.0000 |
| `(C) Cascade Policy 1` | 0.8495 +/- 0.0098 | 70.1 +/- 38.3 | 0.0344 +/- 0.0103 | 7.8069 +/- 0.0022 |
| `(D) Late Fusion` | 0.8641 +/- 0.0218 | 224.1 +/- 70.4 | 1.0000 +/- 0.0000 | 8.0087 +/- 0.0000 |
| `(E) Cascade Policy 2 (val-routed)` | 0.8854 +/- 0.0255 | 101.9 +/- 37.1 | 0.1358 +/- 0.0911 | 7.8281 +/- 0.0191 |

### Per-Class Test F1 (Mean +/- Std over 3 Seeds)

| Class | Support | (A) RF Alone | (B) CNN-BiLSTM | (C) Policy 1 | (D) Late Fusion | (E) Policy 2 |
| :--- | ---: | :---: | :---: | :---: | :---: | :---: |
| Benign | 282,077 | 0.9871 +/- 0.0001 | 0.9937 +/- 0.0008 | 0.9931 +/- 0.0005 | 0.9952 +/- 0.0011 | 0.9926 +/- 0.0013 |
| DoS/DDoS | 62,390 | 0.9519 +/- 0.0003 | 0.9801 +/- 0.0043 | 0.9701 +/- 0.0033 | 0.9812 +/- 0.0057 | 0.9650 +/- 0.0081 |
| PortScan | 284 | 0.2604 +/- 0.0016 | 0.6534 +/- 0.0214 | 0.9082 +/- 0.0366 | 0.6633 +/- 0.0518 | 0.6974 +/- 0.0914 |
| BruteForce | 1,253 | 0.9769 +/- 0.0006 | 0.9880 +/- 0.0020 | 0.9917 +/- 0.0018 | 0.9973 +/- 0.0005 | 0.9934 +/- 0.0024 |
| WebAttack | 431 | 0.2293 +/- 0.0008 | 0.7557 +/- 0.0227 | 0.9482 +/- 0.0445 | 0.8475 +/- 0.0968 | 0.9486 +/- 0.0449 |
| Bot | 260 | 0.7757 +/- 0.0007 | 0.1533 +/- 0.0303 | 0.2857 +/- 0.0272 | 0.7002 +/- 0.0783 | 0.7156 +/- 0.0445 |
| Infiltration/Heartbleed/Other | 11 | 0.9061 +/- 0.0052 | 0.3955 +/- 0.0512 | 0.6010 +/- 0.0266 | 0.6746 +/- 0.0375 | 0.7824 +/- 0.0755 |

- Standalone Random Forest (`eval_20261211T043434Z.md`): `cic20` macro-F1 `0.6339 +/- 0.0533` (`FPR 1.117% +/- 0.004%`, `23.93 MB`) vs `suricata16` macro-F1 `0.6611 +/- 0.0679` (`FPR 1.133% +/- 0.005%`, `22.41 MB`).
- Single-row CPU inference latency (`cascade_20261212T110316Z.md` & `cnn_bilstm_onnx_manifest.json`):
  - RF single mean/p50: `7.800 / 7.697 ms`
  - ONNX single mean/p50/p95 (`500` runs, `ort_threads=1`): `0.209 / 0.1807 / 0.3428 ms`

## Limitations

- **2017 Lab Traffic & Domain Shift:** Models were trained on CIC-IDS2017 synthetic lab captures and may degrade under real-world enterprise or modern encrypted traffic distributions.
- **Bot Regression under Policy 1:** The CNN-BiLSTM (`Bot` F1 `0.1533 +/- 0.0303`) and Cascade Policy 1 (`0.2857 +/- 0.0272`) underperform RF Alone (`0.7757 +/- 0.0007`) because Policy 1 routes `BOT` flows to Stage 2. Validation-routed Policy 2 (`0.7156 +/- 0.0445`) mitigates most of this loss.
- **Low Test Support & Uncorrected Labels:** `Infiltration/Heartbleed/Other` has only `11` test flows (`< 50`, excluded from `Macro-F1 (sup>=50)`), and third-party Engelen corrected labels were `not applied`.
- **Model-Only CPU Latency:** Reported millisecond latencies measure isolated single-row model inference on local CPU, excluding network ingestion, database writes, or queue transport.

## Citation & Dataset Attribution

Dataset: **CIC-IDS2017** (Canadian Institute for Cybersecurity, University of New Brunswick). Please refer to the official UNB CIC-IDS2017 publication and dataset portal for dataset terms of use and citation details:

- Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization"*, 4th International Conference on Information Systems Security and Privacy (ICISSP), 2018.
