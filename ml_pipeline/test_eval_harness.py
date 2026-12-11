"""Unit tests for paper-valid ml_pipeline/eval_harness.py."""

import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

ML_DIR = Path(__file__).resolve().parent
REPO_ROOT = ML_DIR.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from calibration_analysis import (  # noqa: E402
    analyze_confidence_gate,
    build_three_way_splits,
    calibrate_prefit,
    compute_ece_and_reliability,
    compute_multiclass_brier,
    suggest_auto_contain_classes,
)
from eval_harness import (  # noqa: E402
    CIC_RAW_HEADER_ALIASES,
    clean_day_dataframe,
    count_and_remove_cross_split_duplicates,
    derive_feature_sets,
    evaluate_single_seed,
    get_class_names,
    parse_trafficlabelling_timestamps,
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

    def test_timestamp_dayfirst_and_afternoon_12h_shift(self):
        parsed = parse_trafficlabelling_timestamps(
            pd.Series(["7/7/2017 3:30", "03/07/2017 08:55:58"])
        )
        self.assertEqual(parsed.iloc[0], pd.Timestamp("2017-07-07 15:30:00"))
        self.assertEqual(parsed.iloc[1], pd.Timestamp("2017-07-03 08:55:58"))

        sets = derive_feature_sets()
        cols = sets["suricata16"]
        n_rows = 4
        df = pd.DataFrame({c: np.arange(n_rows, dtype=float) for c in cols})
        df["Timestamp"] = [
            "7/7/2017 1:00",
            "7/7/2017 9:30",
            "7/7/2017 3:30",
            "7/7/2017 12:15",
        ]
        df["Source IP"] = ["10.0.0.1"] * n_rows
        df["Flow ID"] = [f"f{i}" for i in range(n_rows)]
        df["Label"] = ["BENIGN"] * n_rows
        cleaned, st = clean_day_dataframe(df, cols, taxonomy="cic7", file_name="synthetic_ts.csv")
        self.assertEqual(st["ts_min"], "2017-07-07 09:30:00")
        self.assertEqual(st["ts_max"], "2017-07-07 15:30:00")
        self.assertEqual(
            list(cleaned["Timestamp"]),
            ["7/7/2017 9:30", "7/7/2017 12:15", "7/7/2017 1:00", "7/7/2017 3:30"],
        )


class CalibrationAnalysisTest(unittest.TestCase):
    def test_three_way_split_disjoint_calibrated_proba_sum_and_manifest_loader(self):
        import hashlib
        import json
        import joblib
        from sklearn.ensemble import RandomForestClassifier
        from detection.core_ml.inference import MODEL_DIR, IntrusionClassifier, ModelArtifactError

        sets = derive_feature_sets()
        cols = sets["suricata16"]
        n_rows = 300
        rng = np.random.default_rng(11)
        df = pd.DataFrame({c: rng.normal(loc=5.0, scale=1.5, size=n_rows) for c in cols})
        df["Flow Duration"] = np.arange(1, n_rows + 1, dtype=float)
        labels = ["BENIGN"] * n_rows
        for idx in range(20, 45):
            labels[idx] = "DDoS"
        for idx in range(110, 135):
            labels[idx] = "DDoS"
        for idx in range(210, 235):
            labels[idx] = "FTP-Patator"
        for idx in range(260, 285):
            labels[idx] = "FTP-Patator"
        df["Label"] = labels

        fit_df, cal_df, test_df, split_info = build_three_way_splits(
            [("day1.csv", df)],
            cols,
            taxonomy="cic7",
            k_test=10,
            test_chunks=2,
            k_cal=8,
            cal_chunks=2,
            gap_rows=2,
        )
        self.assertEqual(split_info["overlap_verified"], {"fit_cal": 0, "fit_test": 0, "cal_test": 0})
        fit_ids = set(fit_df["Flow Duration"])
        cal_ids = set(cal_df["Flow Duration"])
        test_ids = set(test_df["Flow Duration"])
        self.assertEqual(fit_ids & cal_ids, set())
        self.assertEqual(fit_ids & test_ids, set())
        self.assertEqual(cal_ids & test_ids, set())

        X_fit = fit_df[cols].values.astype(np.float32)
        y_fit = fit_df["label_int"].values
        X_cal = cal_df[cols].values.astype(np.float32)
        y_cal = cal_df["label_int"].values
        X_test = test_df[cols].values.astype(np.float32)
        y_test = test_df["label_int"].values

        rf = RandomForestClassifier(n_estimators=10, random_state=42).fit(X_fit, y_fit)
        cal_sig = calibrate_prefit(rf, X_cal, y_cal, method="sigmoid")
        cal_iso = calibrate_prefit(rf, X_cal, y_cal, method="isotonic")
        for cal_model in (cal_sig, cal_iso):
            probs = cal_model.predict_proba(X_test)
            self.assertTrue(np.allclose(probs.sum(axis=1), 1.0, atol=1e-6))

        ece, bins = compute_ece_and_reliability(
            y_test, cal_sig.predict_proba(X_test), n_bins=10, classes=cal_sig.classes_
        )
        self.assertEqual(len(bins), 10)
        self.assertGreaterEqual(ece, 0.0)
        brier = compute_multiclass_brier(y_test, cal_sig.predict_proba(X_test), classes=cal_sig.classes_)
        self.assertGreaterEqual(brier, 0.0)

        # Save temporary calibrated manifest and confirm inference.py loads & verifies hash
        tmp_pkl = Path(MODEL_DIR) / "_test_cal_rf.pkl"
        tmp_manifest = Path(MODEL_DIR) / "_test_cal_manifest.json"
        self.addCleanup(lambda: tmp_pkl.unlink(missing_ok=True))
        self.addCleanup(lambda: tmp_manifest.unlink(missing_ok=True))

        joblib.dump(cal_sig, tmp_pkl)
        sha = hashlib.sha256(tmp_pkl.read_bytes()).hexdigest()
        canon_feats = [CIC_RAW_HEADER_ALIASES[c] for c in cols]
        cls_names = ["BENIGN", "DOS_DDOS", "PORTSCAN", "BRUTEFORCE", "WEBATTACK", "BOT", "INFILTRATION"]
        tmp_manifest.write_text(
            json.dumps({
                "version": "v-test-cal",
                "dataset": "CIC-IDS2017",
                "taxonomy": "cic7",
                "calibration_method": "sigmoid",
                "model_file": tmp_pkl.name,
                "model_sha256": sha,
                "benign_class": "BENIGN",
                "classes": cls_names,
                "features": canon_feats,
            }),
            encoding="utf-8",
        )
        ic = IntrusionClassifier()
        self.addCleanup(ic.load)
        self.assertTrue(ic.load(tmp_manifest.name))
        label, conf = ic.predict({f: 1.0 for f in canon_feats})
        self.assertIn(label, cls_names)
        self.assertGreater(conf, 0.0)

        # Tampered hash must raise ModelArtifactError
        bad_data = json.loads(tmp_manifest.read_text(encoding="utf-8"))
        bad_data["model_sha256"] = "0" * 64
        tmp_manifest.write_text(json.dumps(bad_data), encoding="utf-8")
        with self.assertRaises(ModelArtifactError):
            ic.load(tmp_manifest.name)


if __name__ == "__main__":
    unittest.main()
