import unittest

import numpy as np

from ml_pipeline.eval_cascade import (
    bootstrap_strategy_cis,
    cascade_policy_predict,
    compute_brier_multiclass,
    compute_ece,
    compute_gate_metrics,
    estimate_mean_latency_ms,
    late_fusion_predict,
    select_cascade_threshold,
    select_fusion_weight,
    select_policy2_route_classes,
)


def _onehot(idx: int, n_classes: int = 7, conf: float = 0.90) -> np.ndarray:
    rem = (1.0 - conf) / (n_classes - 1)
    v = np.full((n_classes,), rem, dtype=np.float32)
    v[idx] = conf
    return v


class CascadeAndFusionUnitTests(unittest.TestCase):
    def test_cascade_policy_routing_and_threshold_boundary(self):
        # Classes: 0=Benign, 1=DoS/DDoS, 2=PortScan, 3=BruteForce, 4=WebAttack
        p_rf = np.vstack([
            _onehot(0, conf=0.95),  # Benign >= 0.90 -> accept RF (0)
            _onehot(1, conf=0.90),  # DoS == 0.90 -> accept RF (1)
            _onehot(3, conf=0.89),  # BruteForce < 0.90 -> defer to CNN
            _onehot(2, conf=0.99),  # PortScan >= 0.90 -> NOT in allowlist -> defer to CNN
            _onehot(4, conf=0.98),  # WebAttack >= 0.90 -> NOT in allowlist -> defer to CNN
        ])
        p_cnn = np.vstack([
            _onehot(4, conf=0.99),  # ignored because RF accepted
            _onehot(0, conf=0.99),  # ignored because RF accepted
            _onehot(0, conf=0.80),  # used -> class 0
            _onehot(2, conf=0.85),  # used -> class 2
            _onehot(4, conf=0.88),  # used -> class 4
        ])
        y_pred, probs, need_cnn, frac = cascade_policy_predict(p_rf, p_cnn, threshold=0.90)
        np.testing.assert_array_equal(need_cnn, np.array([False, False, True, True, True]))
        np.testing.assert_array_equal(y_pred, np.array([0, 1, 0, 2, 4]))
        self.assertAlmostEqual(frac, 0.6, places=6)
        self.assertAlmostEqual(float(probs[0, 0]), 0.95, places=5)
        self.assertAlmostEqual(float(probs[2, 0]), 0.80, places=5)

    def test_select_cascade_threshold_on_validation_with_tie_break(self):
        # Row 0: Benign RF conf=0.85 (wrong if RF says DoS, or right if Benign) -> let's construct:
        # Row 0 (true=0): RF=0 conf=0.92, CNN=1
        # Row 1 (true=2): RF=0 conf=0.85, CNN=2 (so t=0.80 accepts wrong RF; t>=0.90 defers to right CNN)
        # Row 2 (true=1): RF=1 conf=0.96, CNN=1
        p_rf = np.vstack([
            _onehot(0, conf=0.92),
            _onehot(0, conf=0.85),
            _onehot(1, conf=0.96),
        ])
        p_cnn = np.vstack([
            _onehot(1, conf=0.90),
            _onehot(2, conf=0.95),
            _onehot(1, conf=0.90),
        ])
        y_val = np.array([0, 2, 1], dtype=np.int64)
        best_t, table = select_cascade_threshold(
            p_rf, p_cnn, y_val, thresholds=(0.80, 0.90, 0.95, 0.99)
        )
        # t=0.90 gets all 3 right (macro_f1=1.0) with fewest CNN calls (1/3); t=0.95 gets row 0 wrong
        self.assertEqual(best_t, 0.90)
        self.assertEqual(len(table), 4)

    def test_late_fusion_and_weight_selection(self):
        p_rf = np.vstack([
            _onehot(0, conf=0.80),
            _onehot(0, conf=0.55),
            _onehot(1, conf=0.70),
        ])
        p_cnn = np.vstack([
            _onehot(0, conf=0.60),
            _onehot(2, conf=0.90),
            _onehot(0, conf=0.85),
        ])
        # For row 2 (true=1): 0.6*0.70 + 0.4*0.025 = 0.43 vs CNN 0.6*0.05 + 0.4*0.85 = 0.37 -> w=0.6 predicts 1
        # For row 1 (true=2): w=0.6 puts 0.6*0.55=0.33 for class 0 vs 0.6*0.075+0.4*0.90=0.405 for class 2 -> predicts 2
        y_val = np.array([0, 2, 1], dtype=np.int64)
        best_w, _ = select_fusion_weight(p_rf, p_cnn, y_val, weights=(0.0, 0.5, 0.6, 1.0))
        self.assertEqual(best_w, 0.6)
        y_pred, probs = late_fusion_predict(p_rf, p_cnn, weight_rf=0.6)
        np.testing.assert_array_equal(y_pred, np.array([0, 2, 1]))
        np.testing.assert_allclose(probs.sum(axis=1), np.ones(3), atol=1e-5)

    def test_ece_brier_gate_metrics_and_latency_estimate(self):
        # 4 samples: 2 benign (0), 2 attacks (1, 2)
        # Sample 0: true=0, pred=0 conf=0.90 -> correct
        # Sample 1: true=0, pred=1 conf=0.90 -> benign false flag >=0.85 on DoS/DDoS!
        # Sample 2: true=1, pred=1 conf=0.90 -> TP >=0.85 on DoS/DDoS
        # Sample 3: true=2, pred=2 conf=0.70 -> below 0.85 gate
        probs = np.vstack([
            _onehot(0, conf=0.90),
            _onehot(1, conf=0.90),
            _onehot(1, conf=0.90),
            _onehot(2, conf=0.70),
        ])
        y_true = np.array([0, 0, 1, 2], dtype=np.int64)
        gate = compute_gate_metrics(probs, y_true, threshold=0.85)
        self.assertEqual(gate["benign_total"], 2)
        self.assertEqual(gate["benign_false_flags_above_thresh"], 1)
        self.assertEqual(gate["benign_false_flags_per_100k"], 50000.0)
        dos = gate["per_class"]["DoS/DDoS"]
        self.assertEqual(dos["pred_above_threshold"], 2)
        self.assertEqual(dos["tp_above_threshold"], 1)
        self.assertAlmostEqual(dos["precision"], 0.5, places=6)
        self.assertAlmostEqual(dos["coverage"], 1.0, places=6)
        ps = gate["per_class"]["PortScan"]
        self.assertEqual(ps["pred_above_threshold"], 0)
        self.assertIsNone(ps["precision"])
        self.assertAlmostEqual(ps["coverage"], 0.0, places=6)

        # Perfect calibration edge case
        perf = np.vstack([_onehot(0, conf=1.0), _onehot(1, conf=1.0)])
        self.assertAlmostEqual(compute_ece(perf, np.array([0, 1])), 0.0, places=6)
        self.assertAlmostEqual(compute_brier_multiclass(perf, np.array([0, 1])), 0.0, places=6)

        # Latency estimates
        self.assertAlmostEqual(estimate_mean_latency_ms(5.0, 1.0, 0.0, uses_rf=True), 5.0)
        self.assertAlmostEqual(estimate_mean_latency_ms(5.0, 1.0, 1.0, uses_rf=False), 1.0)
        self.assertAlmostEqual(estimate_mean_latency_ms(5.0, 1.0, 0.25, uses_rf=True), 5.25)
        self.assertAlmostEqual(estimate_mean_latency_ms(5.0, 1.0, 1.0, uses_rf=True), 6.0)

    def test_policy2_validation_routing_and_cascade(self):
        # 5 samples on val covering classes 0 (Benign), 1 (DoS/DDoS), 2 (PortScan)
        # Class 0: 2 samples; RF gets 2/2 (F1=1.0), CNN gets 2/2 (F1=1.0) -> 1.0 >= 0.95 -> in R
        # Class 1: 2 samples; RF gets 1/2 TP + 0 FP (F1=0.6667), CNN gets 1/2 TP + 1 FP (F1=0.5) -> in R
        # Class 2: 2 samples; RF misses both (F1=0.0), CNN gets both (F1=1.0) -> 0.0 < 0.95 -> NOT in R
        # Class 3..6: val_support=0 -> NOT in R
        y_val = np.array([0, 0, 1, 1, 2, 2], dtype=np.int64)
        y_rf_val = np.array([0, 0, 1, 2, 1, 0], dtype=np.int64)
        # Wait: make RF class 0 FP? Keep RF exact: [0, 0, 1, 0, 0, 0] -> class 0 F1 < 1, class 1 F1=0.667, class 2 F1=0
        # Simpler: y_val=[0,0, 1,1, 2,2], y_rf=[0,0, 1,2, 1,1] -> C0: TP=2,FP=0,FN=0 (F1=1.0);
        # C1: TP=1,FP=2,FN=1 (F1=2/5=0.40); C2: TP=0 (F1=0.0)
        # y_cnn=[0,0, 1,1, 2,2] -> C0 F1=1.0, C1 F1=1.0, C2 F1=1.0 -> only C0 in R!
        # Let's make C1 close: RF gets both C1 right and 1 C2 mistaken as C1 -> C1 F1 = 4/5 = 0.80, CNN C1 F1 = 1.0 -> 0.80 < 0.95 (excluded)
        # Wait: let's include 4 classes: C0 (both F1=1.0), C1 (RF F1=1.0, CNN F1=1.0), C2 (RF F1=0.0, CNN F1=1.0)
        y_rf_val = np.array([0, 0, 1, 1, 0, 0], dtype=np.int64)  # C0: TP=2,FP=2 -> F1=0.667; C1: F1=1.0; C2: F1=0.0
        y_cnn_val = np.array([0, 0, 1, 0, 2, 2], dtype=np.int64)  # C0: TP=2,FP=1 -> F1=0.80; C1: TP=1,FP=0 -> F1=0.667; C2: F1=1.0
        # Check margins:
        # C0: RF 0.6667 vs CNN 0.8000 -> diff -0.1333 (< -0.05) -> NOT in R
        # C1: RF 1.0000 vs CNN 0.6667 -> in R!
        # C2: RF 0.0000 vs CNN 1.0000 -> NOT in R
        r_idx, details = select_policy2_route_classes(y_val, y_rf_val, y_cnn_val, margin=0.05)
        self.assertEqual(r_idx, [1])
        self.assertTrue(details["DoS/DDoS"]["in_R"])
        self.assertFalse(details["Benign"]["in_R"])
        self.assertFalse(details["PortScan"]["in_R"])
        self.assertFalse(details["BruteForce"]["in_R"])  # unsupported (val_support == 0)

        p_rf_te = np.vstack([
            _onehot(1, conf=0.92),  # in R & >=0.90 -> accept RF (1)
            _onehot(0, conf=0.99),  # NOT in R -> defer to CNN
        ])
        p_cnn_te = np.vstack([
            _onehot(2, conf=0.95),
            _onehot(0, conf=0.85),
        ])
        y_pred, _probs, need_cnn, frac = cascade_policy_predict(
            p_rf_te, p_cnn_te, threshold=0.90, rf_accept_classes=r_idx
        )
        np.testing.assert_array_equal(need_cnn, np.array([False, True]))
        np.testing.assert_array_equal(y_pred, np.array([1, 0]))
        self.assertAlmostEqual(frac, 0.5, places=6)

    def test_bootstrap_strategy_cis_bincount_contains_point_estimate(self):
        rng = np.random.default_rng(7)
        n = 120
        y_true = np.array([0] * 60 + [1] * 40 + [2] * 20, dtype=np.int64)
        y_rf = y_true.copy()
        # Introduce some RF errors so bootstrap intervals have non-zero width
        y_rf[0:6] = 1     # 6 benign FP -> FPR = 10,000 / 100k
        y_rf[60:68] = 0   # 8 missed DoS
        y_rf[100:110] = 0 # 10 missed PortScan
        y_cnn = y_true.copy()
        y_cnn[0:2] = 2    # 2 benign FP
        y_cnn[100:103] = 0

        res = bootstrap_strategy_cis(
            y_true,
            {"A_rf": y_rf, "E_pol2": y_cnn},
            n_resamples=200,
            seed=43,
            min_support_macro=20,
        )
        for key in ("A_rf", "E_pol2"):
            s = res[key]
            self.assertLessEqual(s["macro_f1"]["ci_low"], s["macro_f1"]["point"])
            self.assertLessEqual(s["macro_f1"]["point"], s["macro_f1"]["ci_high"])
            self.assertLess(s["macro_f1"]["ci_low"], s["macro_f1"]["ci_high"])

            self.assertLessEqual(s["fpr_per_100k_benign"]["ci_low"], s["fpr_per_100k_benign"]["point"])
            self.assertLessEqual(s["fpr_per_100k_benign"]["point"], s["fpr_per_100k_benign"]["ci_high"])

            for cname in ("Benign", "DoS/DDoS", "PortScan"):
                cf1 = s["per_class"][cname]["f1"]
                self.assertLessEqual(cf1["ci_low"], cf1["point"])
                self.assertLessEqual(cf1["point"], cf1["ci_high"])
                _ = rng  # silence unused lint if any


if __name__ == "__main__":
    unittest.main()
