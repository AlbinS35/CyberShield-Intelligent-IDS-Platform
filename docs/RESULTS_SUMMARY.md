# CyberShield Phase 2 Verified Results Summary

All metrics below are reproduced **verbatim** from `ml_pipeline/results/*.md` (`cascade_20261212T110316Z.md`, `eval_20261211T043434Z.md`, `replay_20261215T044252Z.md`) and the two model manifests (`suricata16_manifest.json`, `cnn_bilstm_onnx_manifest.json`). Any metric absent from those files is explicitly marked **`not measured`**.

---

## 1. Dataset, Taxonomy, and Chronological Split (`eval_20261211T043434Z.md`)

- **Dataset:** CIC-IDS2017 (`ml_pipeline\data\MachineLearningCVE\TrafficLabelling`, timestamp-ordered).
- **Taxonomy (`cic7`):** `Benign`, `DoS/DDoS`, `PortScan`, `BruteForce`, `WebAttack`, `Bot`, `Infiltration/Heartbleed/Other`.
- **Chronological within-day split:** Each capture day is partitioned into `K=10` contiguous chunks per day with `gap=100 rows/boundary` dropped, using coverage-aware chunk assignment so multi-chunk classes appear in both splits.
- **Data hygiene:** Exact-feature global deduplication yielded `0` shared train/test duplicates; third-party Engelen corrected labels were **`not applied`**.
- **Rebalancing:** Capped SMOTE applied strictly to the **training fold only** (validation and test splits remain at natural class mix).

---

## 2. Deployed Models (`suricata16_manifest.json`, `cnn_bilstm_onnx_manifest.json`)

- **Stage 1 — `suricata16` Random Forest (`suricata16_rf_model.pkl`):**
  - Version: `v3.0-suricata16`, trained `2026-12-10`, `n_estimators: 50`, 16 Suricata-compatible flow features, model size `22.41 MB` (`eval_20261211T043434Z.md`).
  - Standalone `suricata16` RF (`eval_20261211T043434Z.md`): Macro-F1 `0.6611 +/- 0.0679`, FPR `1.133% +/- 0.005%`, single `p50/p95` `6.412 / 9.931 ms`, batch-256 `0.0270 ms/row` (vs `cic20` Macro-F1 `0.6339 +/- 0.0533`, FPR `1.117% +/- 0.004%`, `23.93 MB`).
- **Stage 2 — CNN-BiLSTM ONNX (`cnn_bilstm_seed43.onnx`):**
  - Checkpoint selected strictly by highest validation macro-F1: Seed `43`, Epoch `13`, `source_val_macro_f1: 0.813977`.
  - Sequence window `window_size: 10`, ONNX `opset_version: 17`, size `327.69 KB` (`335556` bytes).
  - PyTorch vs ONNX parity (`1000` test windows): `max_abs_diff = 8.58306884765625e-06` (`< 1e-4`), `argmax_match_rate = 1.0`.
  - ONNX single-window CPU latency (`500` runs, `ort_threads=1`): `0.209 ms` mean / `0.1807 ms` p50 (`0.181 ms` rounded) / `0.3428 ms` p95.

---

## 3. Headline Evaluation Table (`cascade_20261212T110316Z.md`)

Evaluated on `346,706` held-out test flows across seeds `[42, 43, 44]` (`RF single mean/p50: 7.800 / 7.697 ms`, `ONNX single mean/p50: 0.209 / 0.181 ms`).

> **Note:** Cascade Policy 2 `(E)` was added after seeing Policy 1 results; the validation margin `0.05` is fixed in advance (not tuned) and routing set `R` is selected strictly on validation.

| Strategy | Macro-F1 (`sup>=50`) | FPR / 100k Benign | CNN Usage (Fraction / %) | Est. Mean Latency (ms) |
| :--- | :---: | :---: | :---: | :---: |
| `(A) RF Alone (argmax)` | `0.6969 +/- 0.0004` | `1114.5 +/- 3.1` | `0.0000 +/- 0.0000` (`0.00%`) | `7.7997 +/- 0.0000` |
| `(B) CNN-BiLSTM Alone` | `0.7540 +/- 0.0117` | `474.3 +/- 140.0` | `1.0000 +/- 0.0000` (`100.00%`) | `0.2090 +/- 0.0000` |
| `(C) Cascade Policy 1` | `0.8495 +/- 0.0098` | `70.1 +/- 38.3` | `0.0344 +/- 0.0103` (`3.44%`) | `7.8069 +/- 0.0022` |
| `(D) Late Fusion` | `0.8641 +/- 0.0218` | `224.1 +/- 70.4` | `1.0000 +/- 0.0000` (`100.00%`) | `8.0087 +/- 0.0000` |
| `(E) Cascade Policy 2 (val-routed)` | `0.8854 +/- 0.0255` | `101.9 +/- 37.1` | `0.1358 +/- 0.0911` (`13.58%`) | `7.8281 +/- 0.0191` |

---

## 4. Per-Class Test F1 & Bot Regression (`cascade_20261212T110316Z.md`)

| Class | Support | `(A) RF Alone` | `(B) CNN-BiLSTM` | `(C) Policy 1` | `(D) Late Fusion` | `(E) Policy 2` |
| :--- | ---: | :---: | :---: | :---: | :---: | :---: |
| Benign | `282,077` | `0.9871 +/- 0.0001` | `0.9937 +/- 0.0008` | `0.9931 +/- 0.0005` | `0.9952 +/- 0.0011` | `0.9926 +/- 0.0013` |
| DoS/DDoS | `62,390` | `0.9519 +/- 0.0003` | `0.9801 +/- 0.0043` | `0.9701 +/- 0.0033` | `0.9812 +/- 0.0057` | `0.9650 +/- 0.0081` |
| PortScan | `284` | `0.2604 +/- 0.0016` | `0.6534 +/- 0.0214` | `0.9082 +/- 0.0366` | `0.6633 +/- 0.0518` | `0.6974 +/- 0.0914` |
| BruteForce | `1,253` | `0.9769 +/- 0.0006` | `0.9880 +/- 0.0020` | `0.9917 +/- 0.0018` | `0.9973 +/- 0.0005` | `0.9934 +/- 0.0024` |
| WebAttack | `431` | `0.2293 +/- 0.0008` | `0.7557 +/- 0.0227` | `0.9482 +/- 0.0445` | `0.8475 +/- 0.0968` | `0.9486 +/- 0.0449` |
| **Bot (Regression)** | `260` | `0.7757 +/- 0.0007` | `0.1533 +/- 0.0303` | `0.2857 +/- 0.0272` | `0.7002 +/- 0.0783` | `0.7156 +/- 0.0445` |
| Infiltration/Heartbleed/Other | `11` | `0.9061 +/- 0.0052` | `0.3955 +/- 0.0512` | `0.6010 +/- 0.0266` | `0.6746 +/- 0.0375` | `0.7824 +/- 0.0755` |

- **Bot Regression Note:** Because Policy 1 only trusts Stage-1 RF on `{BENIGN, DOS_DDOS, BRUTEFORCE}`, `Bot` flows fall through to CNN-BiLSTM, dropping Bot F1 from `0.7757 +/- 0.0007` (RF Alone) to `0.2857 +/- 0.0272` (Policy 1). Validation-routed Policy 2 retains `Bot` in `R`, restoring Bot F1 to `0.7156 +/- 0.0445`.
- **Small Support Note:** `Infiltration/Heartbleed/Other` has only `11` test flows (`< 50`) and is excluded from `Macro-F1 (sup>=50)`.

---

## 5. Calibration (ECE / Brier) & Confidence `>= 0.85` Gate Analysis (`cascade_20261212T110316Z.md` & `calibration_20261211T044130Z.json`)

- **`(A) RF Alone` (seed `42`, `calibration_20261211T044130Z.json`):** Multi-seed `(A)` ECE/Brier across `[42, 43, 44]` was not in `cascade_20261212T110316Z.md`; single-seed (`42`) values from `calibration_20261211T044130Z.json` are:
  - Uncalibrated `(A) RF Alone`: ECE `0.017732`, Brier `0.046781`, Benign FF `>= 0.85`: `1113.88 / 100k` (`3,142 / 282,077`).
  - Sigmoid-calibrated RF (`best_calibration_method`, `v3.1-suricata16-sigmoid`): ECE `0.016477`, Brier `0.048681`, Benign FF `>= 0.85`: `97.85 / 100k` (`276 / 282,077`); Isotonic ECE `0.016512`.

| Strategy | ECE | Brier Score | Benign False Flag `>= 0.85` (`/ 100k`) |
| :--- | :---: | :---: | :---: |
| `(A) RF Alone (uncalibrated, seed 42)` | `0.017732` | `0.046781` | `1113.88 / 100k` |
| `RF Sigmoid Calibrated (seed 42)` | `0.016477` | `0.048681` | `97.85 / 100k` |
| `(B) CNN-BiLSTM Alone` | `0.0054 +/- 0.0016` | `0.0177 +/- 0.0024` | `252.5 / 100k` |
| `(C) Cascade Policy 1` | `0.0074 +/- 0.0008` | `0.0206 +/- 0.0020` | `35.0 / 100k` |
| `(D) Late Fusion` | `0.0094 +/- 0.0016` | `0.0187 +/- 0.0019` | `7.1 / 100k` |
| `(E) Cascade Policy 2 (val-routed)` | `0.0088 +/- 0.0016` | `0.0233 +/- 0.0046` | `75.5 / 100k` |

### Per-Class `>= 0.85` Precision / Coverage / Benign False Flag

**`(A) RF Alone` (uncalibrated, seed `42`, `calibration_20261211T044130Z.json`):**
- BENIGN (`282,077`): Precision `0.99019`, Coverage `0.982923`
- DOS_DDOS (`62,390`): Precision `0.997914`, Coverage `0.858759`
- PORTSCAN (`284`): Precision `0.28125`, Coverage `0.887324`
- BRUTEFORCE (`1,253`): Precision `0.99081`, Coverage `0.946528`
- WEBATTACK (`431`): Precision `0.129013`, Coverage `0.979118`
- BOT (`260`): Precision `0.631068`, Coverage `1.0`
- INFILTRATION (`11`): Precision `1.0`, Coverage `0.545455`

**`(A) RF Sigmoid Calibrated` (seed `42`, `calibration_20261211T044130Z.json`):**
- BENIGN (`282,077`): Precision `0.983141`, Coverage `0.988422`
- DOS_DDOS (`62,390`): Precision `0.997979`, Coverage `0.862542`
- PORTSCAN (`284`): Precision `0.28139`, Coverage `0.883803`
- BRUTEFORCE (`1,253`): Precision `0.994128`, Coverage `0.94573`
- WEBATTACK (`431`): Precision `null` (`0 / 0`), Coverage `0.0`
- BOT (`260`): Precision `0.637056`, Coverage `0.965385`
- INFILTRATION (`11`): Precision `1.0`, Coverage `0.454545`

**`(C) Cascade Policy 1`:**
- Benign (`282,077`): Precision `0.9888 +/- 0.0012`, Coverage `0.9984 +/- 0.0008`, Benign FF `0.0`
- DoS/DDoS (`62,390`): Precision `0.9990 +/- 0.0002`, Coverage `0.9324 +/- 0.0127`, Benign FF `20.6`
- PortScan (`284`): Precision `0.8697 +/- 0.0563`, Coverage `0.9683 +/- 0.0106`, Benign FF `5.2`
- BruteForce (`1,253`): Precision `0.9979 +/- 0.0017`, Coverage `0.9875 +/- 0.0059`, Benign FF `0.3`
- WebAttack (`431`): Precision `0.9836 +/- 0.0143`, Coverage `0.8229 +/- 0.2556`, Benign FF `1.9`
- Bot (`260`): Precision `0.5000 +/- 0.1000`, Coverage `0.0667 +/- 0.0155`, Benign FF `6.4`
- Infiltration/Heartbleed/Other (`11`): Precision `0.8611 +/- 0.2406`, Coverage `0.3939 +/- 0.2777`, Benign FF `0.6`

**`(E) Cascade Policy 2 (val-routed)`:**
- Benign (`282,077`): Precision `0.9882 +/- 0.0016`, Coverage `0.9983 +/- 0.0007`, Benign FF `0.0`
- DoS/DDoS (`62,390`): Precision `0.9994 +/- 0.0004`, Coverage `0.9201 +/- 0.0256`, Benign FF `12.4`
- PortScan (`284`): Precision `0.5713 +/- 0.0843`, Coverage `0.9918 +/- 0.0020`, Benign FF `10.2`
- BruteForce (`1,253`): Precision `0.9992 +/- 0.0000`, Coverage `0.9875 +/- 0.0059`, Benign FF `0.3`
- WebAttack (`431`): Precision `0.9844 +/- 0.0138`, Coverage `0.8229 +/- 0.2556`, Benign FF `1.8`
- Bot (`260`): Precision `0.6274 +/- 0.0190`, Coverage `0.9167 +/- 0.0219`, Benign FF `50.2`
- Infiltration/Heartbleed/Other (`11`): Precision `0.8889 +/- 0.1924`, Coverage `0.8182 +/- 0.1575`, Benign FF `0.6`

---

## 6. Additional Checks & Ablations

- **SMOTE vs Class-Weights Ablation (Seed `42` CNN-BiLSTM, `434,350` real train / `170,232` val / `346,706` test windows, `epochs_requested=15`):**

| Training Rebalancing | Run ID | Best Epoch | Val Macro-F1 | Test Macro-F1 (`sup>=50`) | FPR / 100k Benign | Bot Test F1 | WebAttack Test F1 | PortScan Test F1 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| SMOTE (`target=5000`) | `cnn_bilstm_20261212T060920Z` | `4` (early-stopped ep `8`) | `0.794522` | `0.742515` | `430.38` | `0.129298` | `0.730077` | `0.64` |
| Class-Weights (`smote=false`) | `cnn_bilstm_20261212T101228Z` | `15` (of `15` max) | `0.746598` | `0.702087` | `1388.63` | `0.149001` | `0.567852` | `0.568528` |

  > **Note:** The class-weighted run reached its best validation macro-F1 (`0.746598`, up from `0.629351` at epoch `14`) at `epoch 15` and was **still improving at the 15-epoch cap** (`epochs_requested: 15`).

- **Redis Streams Ingestion Benchmark:** **`not measured`** (no local Redis instance responded to `redis-cli ping`).
- **Live-vs-Offline Stage-2 Replay (`replay_20261215T044252Z.md`):** On a `30,000`-flow contiguous test slice (`[253187:283187]`), shadow mode achieved `100.0000%` (`30,000 / 30,000`) label agreement across `rf_only`, `policy1`, and `policy2` (`4.768e-07` max CNN prob abs diff), and active mode produced `0` gate, allowlist, or `UNSCORED` violations. (Elapsed wall time `3360.96s` reflects database row writes in the test harness, not model inference latency.)

---

## 7. Claims You Must NOT Make

1. **Do NOT quote Phase 1 random-split figures (`97.3%` or `95.86%`)** as Phase 2 CIC-IDS2017 detection accuracy.
2. **Do NOT claim `200` trees** — the live `suricata16` Random Forest has **`n_estimators: 50`**.
3. **Do NOT call the split cross-day `"day-based splits"`** — it is **within-day chronological splitting (`K=10` contiguous chunks per day with boundary gaps)** so single-day attack classes appear in both train and test.
4. **Do NOT present `~7.8 ms` / `0.21 ms` as end-to-end API latency** — those timings are **isolated single-row CPU model inference latencies**, excluding HTTP, serialization, Redis, and PostgreSQL writes.
5. **Do NOT treat `+/-` values as cross-split variance** — they measure **model training seed variance (`[42, 43, 44]`) on one fixed split**.
6. **Do NOT cite unmeasured figures** for Redis Streams events/sec (`not measured`) or claim multi-seed ECE for `(A) RF Alone` (RF ECE/gate numbers above are single-seed `42`).
