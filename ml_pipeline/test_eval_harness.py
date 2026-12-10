"""Unit tests for paper-valid ml_pipeline/eval_harness.py."""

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
    count_and_remove_cross_split_duplicates,
    derive_feature_sets,
    evaluate_single_seed,
    get_class_names,
    split_day_k_chunks,
)


class EvalHarnessPaperValidTest(unittest.TestCase):
    def test_feature_set_derivation_from_live_extractor(self):
        sets = derive_feature_sets()
        self.assertEqual(len(sets["cic20"]), 20)
        self.assertEqual(len(sets["suricata16"]), 16)
        self.assertTrue(set(sets["suricata16"]).issubset(set(sets["cic20"])))

    def test_k10_chunk_split_zero_overlap_and_supported_classes_only(self):
        sets = derive_feature_sets()
        cols = sets["cic20"]
        n_rows = 240
        rng = np.random.default_rng(7)
        data = {c: rng.normal(loc=10.0, scale=2.0, size=n_rows) for c in cols}
        data["Flow Duration"] = np.arange(n_rows, dtype=float)
        labels = ["BENIGN"] * n_rows
        for i in range(15, 30):
            labels[i] = "FTP-Patator"
        for i in range(65, 80):
            labels[i] = "FTP-Patator"
        for i in range(140, 165):
            labels[i] = "PortScan"
        data["Label"] = labels
        df_raw = pd.DataFrame(data)

        cleaned, st = clean_day_dataframe(df_raw, cols, taxonomy="cic7", file_name="synthetic.csv")
        self.assertFalse(st["has_traffic_labelling_cols"])

        tr_df, te_df, meta = split_day_k_chunks(cleaned, k_chunks=10, gap_rows=2, test_chunks=2)
        self.assertGreater(meta["gap_rows_dropped"], 0)
        te_df, _ = count_and_remove_cross_split_duplicates(tr_df, te_df, cols)
        _, shared = count_and_remove_cross_split_duplicates(tr_df, te_df, cols)
        self.assertEqual(shared, 0)

        self.assertIn(3, set(tr_df["label_int"].unique()))  # BruteForce
        self.assertIn(3, set(te_df["label_int"].unique()))
        self.assertEqual(set(tr_df["Flow Duration"]) & set(te_df["Flow Duration"]), set())

        res, _, _ = evaluate_single_seed(
            tr_df[cols].values.astype(np.float32),
            tr_df["label_int"].values,
            te_df[cols].values.astype(np.float32),
            te_df["label_int"].values,
            class_names=get_class_names("cic7"),
            seed=42,
            n_estimators=10,
            max_depth=10,
            smote_cap=50,
            measure_lat=True,
        )
        for cname, metrics in res["per_class"].items():
            self.assertGreater(metrics["support"], 0, msg=f"{cname} had 0 test support")
        self.assertIn("Bot", res["excluded_zero_support_classes"])
        self.assertEqual(res["latency"]["n_jobs_eval"], 1)


if __name__ == "__main__":
    unittest.main()
