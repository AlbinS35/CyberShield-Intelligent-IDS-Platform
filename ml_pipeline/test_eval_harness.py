"""Unit tests for ml_pipeline/eval_harness.py (contiguous split & dynamic feature-set derivation)."""

import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from eval_harness import (  # noqa: E402
    clean_day_dataframe,
    contiguous_temporal_split,
    derive_feature_sets,
)


class EvalHarnessTest(unittest.TestCase):
    def test_feature_set_derivation_from_live_extractor(self):
        sets = derive_feature_sets()
        self.assertEqual(len(sets["cic20"]), 20)
        self.assertEqual(len(sets["suricata16"]), 16)
        self.assertTrue(set(sets["suricata16"]).issubset(set(sets["cic20"])))
        dropped = set(sets["cic20"]) - set(sets["suricata16"])
        self.assertEqual(
            dropped,
            {"Flow IAT Mean", "Fwd IAT Mean", "Bwd IAT Mean", "Fwd PSH Flags"},
        )

    def test_contiguous_split_has_no_overlap_and_drops_gap(self):
        sets = derive_feature_sets()
        cols = sets["cic20"]
        n_rows = 100
        rows = {c: np.arange(n_rows, dtype=float) for c in cols}
        rows["Label"] = ["BENIGN" if i % 2 == 0 else "DoS Hulk" for i in range(n_rows)]
        df_raw = pd.DataFrame(rows)

        cleaned, _ = clean_day_dataframe(df_raw, cols)
        train_df, gap_df, test_df = contiguous_temporal_split(cleaned)

        self.assertEqual(len(train_df), 70)
        self.assertEqual(len(gap_df), 10)
        self.assertEqual(len(test_df), 20)

        train_vals = set(train_df["Flow Duration"].tolist())
        gap_vals = set(gap_df["Flow Duration"].tolist())
        test_vals = set(test_df["Flow Duration"].tolist())

        self.assertEqual(train_vals & test_vals, set())
        self.assertEqual(train_vals & gap_vals, set())
        self.assertEqual(gap_vals & test_vals, set())
        self.assertLess(max(train_vals), min(test_vals))


if __name__ == "__main__":
    unittest.main()
