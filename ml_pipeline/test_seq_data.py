"""Unit tests for ml_pipeline/seq_data.py: split isolation, left-padding, masks, and SMOTE."""

import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))


class SequenceDataWindowTest(unittest.TestCase):
    def test_no_window_crosses_split_boundary_and_padding_mask_correct(self):
        from eval_harness import clean_day_dataframe, split_day_k_chunks
        from seq_data import (
            LazyHostSequenceDataset,
            _tag_contiguous_blocks,
            build_lazy_host_window_indices,
            cap_benign_train_windows,
            load_suricata16_csv_columns,
            smote_minority_train_windows,
        )

        cols = load_suricata16_csv_columns()
        self.assertEqual(len(cols), 16)

        # Single host sends 60 flows sequentially across time
        n_rows = 60
        df = pd.DataFrame({c: np.arange(1, n_rows + 1, dtype=np.float32) for c in cols})
        df["Timestamp"] = [f"7/7/2017 9:{i:02d}" for i in range(n_rows)]
        df["Source IP"] = "192.168.10.50"
        df["Flow ID"] = [f"flow-{i}" for i in range(n_rows)]
        labels = ["BENIGN"] * n_rows
        for i in range(18, 25):
            labels[i] = "PortScan"
        for i in range(42, 50):
            labels[i] = "PortScan"
        df["Label"] = labels

        clean_df, _ = clean_day_dataframe(df, cols, taxonomy="cic7", file_name="synth.csv")
        clean_df["_seq_pos"] = np.arange(len(clean_df), dtype=np.int64)
        tr_df, te_df, _ = split_day_k_chunks(clean_df, k_chunks=10, gap_rows=2, test_chunks=2)

        tr_df = _tag_contiguous_blocks(tr_df, "synth.csv").reset_index(drop=True)
        te_df = _tag_contiguous_blocks(te_df, "synth.csv").reset_index(drop=True)

        tr_seq_set = set(tr_df["_seq_pos"].tolist())
        te_seq_set = set(te_df["_seq_pos"].tolist())
        self.assertEqual(tr_seq_set & te_seq_set, set())

        # Build windows independently inside test split
        X_te = te_df[cols].to_numpy(dtype=np.float32)
        te_idx, te_y = build_lazy_host_window_indices(te_df, window_size=10)
        ds_te = LazyHostSequenceDataset(X_te, te_idx, te_y)

        # Every index referenced inside test windows belongs ONLY to te_df rows (never train/gap)
        valid_pos = te_idx[te_idx >= 0]
        referenced_seq_pos = set(te_df["_seq_pos"].iloc[valid_pos].tolist())
        self.assertTrue(referenced_seq_pos.issubset(te_seq_set))
        self.assertEqual(referenced_seq_pos & tr_seq_set, set())

        # First window of test split has 1 active flow at t=9 and 9 left-padded zeros
        x0, m0, _y0 = ds_te[0]
        self.assertEqual(tuple(x0.shape), (10, 16))
        self.assertEqual(m0.tolist(), [0.0] * 9 + [1.0])
        self.assertTrue(np.allclose(x0[:9].numpy(), 0.0))
        self.assertTrue(np.allclose(x0[9].numpy(), X_te[0]))

        # Third window of first block has 3 active steps at tail and 7 padded zeros
        x2, m2, _ = ds_te[2]
        self.assertEqual(m2.tolist(), [0.0] * 7 + [1.0, 1.0, 1.0])

        # Verify BENIGN cap and SMOTE on train only without modifying test
        X_tr = tr_df[cols].to_numpy(dtype=np.float32)
        tr_idx, tr_y = build_lazy_host_window_indices(tr_df, window_size=10)
        cap_idx, cap_y = cap_benign_train_windows(tr_idx, tr_y, max_benign=5, seed=42)
        self.assertEqual(int((cap_y == 0).sum()), 5)
        syn_x, syn_m, syn_y = smote_minority_train_windows(
            X_tr, cap_idx, cap_y, target_per_class=20, seed=42
        )
        self.assertIsNotNone(syn_x)
        self.assertEqual(syn_x.shape[1:], (10, 16))
        self.assertTrue(np.all(syn_m[:, -1] == 1.0))

    def test_cnn_bilstm_forward_masking_and_metrics(self):
        import torch
        from train_cnn_bilstm import CNNBiLSTM, compute_eval_metrics

        model = CNNBiLSTM(in_features=16, num_classes=7)
        x = torch.randn(4, 10, 16)
        mask = torch.ones(4, 10)
        mask[:, :7] = 0.0
        logits = model(x, mask)
        self.assertEqual(tuple(logits.shape), (4, 7))

        # Changing masked-out padding timesteps must not alter output logits
        x_alt = x.clone()
        x_alt[:, :7, :] = 999.0
        logits_alt = model(x_alt, mask)
        self.assertTrue(torch.allclose(logits, logits_alt, atol=1e-5))

        y_true = np.array([0] * 60 + [1] * 55 + [2] * 10)
        y_pred = np.array([0] * 58 + [1] * 2 + [1] * 55 + [0] * 10)
        m = compute_eval_metrics(y_true, y_pred)
        self.assertIn("PortScan", m["excluded_lt_50"])
        self.assertGreater(m["macro_f1_support_ge_50"], 0.9)
        self.assertAlmostEqual(m["fpr"], 2 / 60, places=5)


if __name__ == "__main__":
    unittest.main()
