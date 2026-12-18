"""
ML Inference Engine
Random Forest classifier for network intrusion detection.
Supports dual models: NSL-KDD baseline + CIC-IDS2017 modern dataset.
SHAP explanations are computed asynchronously and stored in MLInferenceLog.
"""

import os
import threading
import time
import logging
import numpy as np
from pathlib import Path
from typing import Dict, Any, Tuple, Optional, List

logger = logging.getLogger("cybershield.ml")

# ── Model paths ───────────────────────────────────────────────────────────────
MODEL_DIR = Path(__file__).resolve().parent / "model_bin"

# Default manifest filename (overridable via env MODEL_MANIFEST)
DEFAULT_MODEL_MANIFEST = "suricata16_manifest.json"

# NSL-KDD model (legacy fallback)
NSL_MODEL_PATH   = MODEL_DIR / "rf_model.pkl"
NSL_SCALER_PATH  = MODEL_DIR / "scaler.pkl"

# CIC-IDS2017 20-feature model (rollback option via cic20_manifest.json)
CIC_MODEL_PATH   = MODEL_DIR / "cic_rf_model.pkl"
CIC_SCALER_PATH  = MODEL_DIR / "cic_scaler.pkl"

# ── NSL-KDD feature schema (41 features) ─────────────────────────────────────
NSL_FEATURE_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]

# ── CIC-IDS2017 feature schema (20 features matching cic_features.json) ────────
# Exact positional order expected by cic_rf_model.pkl and cic_scaler.pkl.
CIC_FEATURE_COLUMNS = [
    "flow_duration",       # Flow Duration (microseconds)
    "fwd_packets",         # Total Fwd Packets
    "bwd_packets",         # Total Backward Packets
    "src_bytes",           # Total Length of Fwd Packets
    "dst_bytes",           # Total Length of Bwd Packets
    "fwd_pkt_len_mean",    # Fwd Packet Length Mean
    "bwd_pkt_len_mean",    # Bwd Packet Length Mean
    "flow_bytes_s",        # Flow Bytes/s
    "flow_packets_s",      # Flow Packets/s
    "flow_iat_mean",       # Flow IAT Mean
    "fwd_iat_mean",        # Fwd IAT Mean
    "bwd_iat_mean",        # Bwd IAT Mean
    "fwd_psh_flags",       # Fwd PSH Flags
    "fin_flag_count",      # FIN Flag Count
    "syn_flag_count",      # SYN Flag Count
    "rst_flag_count",      # RST Flag Count
    "psh_flag_count",      # PSH Flag Count
    "ack_flag_count",      # ACK Flag Count
    "urg_flag_count",      # URG Flag Count
    "down_up_ratio",       # Down/Up Ratio
]

# Map raw CIC-IDS2017 CSV headers (cic_features.json) to canonical keys
CIC_RAW_HEADER_ALIASES = {
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "fwd_packets",
    "Total Backward Packets": "bwd_packets",
    "Total Length of Fwd Packets": "src_bytes",
    "Total Length of Bwd Packets": "dst_bytes",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Flow Bytes/s": "flow_bytes_s",
    "Flow Packets/s": "flow_packets_s",
    "Flow IAT Mean": "flow_iat_mean",
    "Fwd IAT Mean": "fwd_iat_mean",
    "Bwd IAT Mean": "bwd_iat_mean",
    "Fwd PSH Flags": "fwd_psh_flags",
    "FIN Flag Count": "fin_flag_count",
    "SYN Flag Count": "syn_flag_count",
    "RST Flag Count": "rst_flag_count",
    "PSH Flag Count": "psh_flag_count",
    "ACK Flag Count": "ack_flag_count",
    "URG Flag Count": "urg_flag_count",
    "Down/Up Ratio": "down_up_ratio",
}

# ── Attack class labels (shared across both models) ───────────────────────────
ATTACK_CLASSES = {
    0: "NORMAL",
    1: "DOS",
    2: "PROBE",
    3: "R2L",
    4: "U2R",
}


class ModelArtifactError(RuntimeError):
    """Raised when an ML manifest, model, or scaler artifact is missing or fails SHA-256 verification."""


class IntrusionClassifier:
    """
    Singleton wrapper around the trained Random Forest model(s).

    Load priority:
      1. Manifest specified by MODEL_MANIFEST (default: suricata16_manifest.json),
         with mandatory SHA-256 verification before unpickling.
      2. Legacy CIC-IDS2017 / NSL-KDD models ONLY when MODEL_ALLOW_FALLBACK=true.

    SHAP explanations are computed on-demand and returned as a ranked list.
    """

    _instance: Optional["IntrusionClassifier"] = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._model        = None
            cls._instance._scaler       = None
            cls._instance._explainer    = None
            cls._instance._feature_cols = NSL_FEATURE_COLUMNS
            cls._instance._class_names  = list(ATTACK_CLASSES.values())
            cls._instance._benign_class = "NORMAL"
            cls._instance._taxonomy     = "nsl5"
            cls._instance._dataset_src  = "NSL-KDD"
            cls._instance._model_version = "v1.0"
            cls._instance._manifest_spec = None
            cls._instance._explainer_lock = threading.Lock()
            cls._instance._last_predict_tls = threading.local()
        return cls._instance

    # ── Loading ───────────────────────────────────────────────────────────────

    @staticmethod
    def _desired_manifest_spec() -> str:
        env_val = os.environ.get("MODEL_MANIFEST", "").strip()
        if env_val:
            return env_val
        try:
            from django.conf import settings as django_settings
            if django_settings.configured:
                setting_val = getattr(django_settings, "MODEL_MANIFEST", "") or ""
                if str(setting_val).strip():
                    return str(setting_val).strip()
        except Exception:
            pass
        return DEFAULT_MODEL_MANIFEST

    @staticmethod
    def _allow_fallback() -> bool:
        env_val = os.environ.get("MODEL_ALLOW_FALLBACK")
        if env_val is not None and env_val.strip() != "":
            return env_val.strip().lower() in {"1", "true", "yes", "on"}
        try:
            from django.conf import settings as django_settings
            if django_settings.configured:
                return bool(getattr(django_settings, "MODEL_ALLOW_FALLBACK", False))
        except Exception:
            pass
        return False

    @staticmethod
    def _compute_sha256(path: Path) -> str:
        import hashlib

        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest().lower()

    @classmethod
    def _verify_artifact(cls, path: Path, expected_sha256: Optional[str], artifact_kind: str) -> None:
        if not path.exists():
            raise ModelArtifactError(f"[ML] Missing {artifact_kind} artifact: {path}")
        if not expected_sha256 or not str(expected_sha256).strip():
            raise ModelArtifactError(
                f"[ML] Missing SHA-256 digest for {artifact_kind} '{path.name}' in manifest."
            )
        actual = cls._compute_sha256(path)
        expected = str(expected_sha256).strip().lower()
        if actual != expected:
            raise ModelArtifactError(
                f"[ML] SHA-256 mismatch for {artifact_kind} '{path.name}': "
                f"expected {expected}, got {actual}"
            )

    @staticmethod
    def _configure_single_thread(estimator: Any) -> None:
        visited = set()
        stack = [estimator]
        while stack:
            obj = stack.pop()
            if obj is None or id(obj) in visited:
                continue
            visited.add(id(obj))
            if hasattr(obj, "n_jobs"):
                try:
                    obj.n_jobs = 1  # single-thread avoids per-row joblib pool overhead
                except Exception:
                    pass
            if hasattr(obj, "estimator"):
                stack.append(obj.estimator)
            for cal in getattr(obj, "calibrated_classifiers_", ()) or ():
                stack.append(cal)

    @staticmethod
    def _unwrap_tree_estimator(estimator: Any) -> Any:
        curr = estimator
        for _ in range(5):
            if hasattr(curr, "estimators_") or hasattr(curr, "tree_"):
                break
            if hasattr(curr, "calibrated_classifiers_") and curr.calibrated_classifiers_:
                curr = curr.calibrated_classifiers_[0]
            elif hasattr(curr, "estimator"):
                curr = curr.estimator
            else:
                break
        return curr

    def _reset_loaded_state(self) -> None:
        self._model = None
        self._scaler = None
        self._explainer = None
        self._manifest_spec = None

    def get_health_status(self) -> Dict[str, Any]:
        """Return safe runtime model health status (loaded, manifest, version, hash_ok)."""
        import json

        spec = self._desired_manifest_spec()
        manifest_path = Path(spec)
        if not manifest_path.is_absolute():
            manifest_path = MODEL_DIR / manifest_path

        import sklearn

        runtime_sklearn_version = str(getattr(sklearn, "__version__", "") or "")
        trained_sklearn_version = None
        hash_ok = False
        manifest_version = self._model_version if self.is_loaded else None
        try:
            if manifest_path.exists():
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest_version = str(manifest.get("version") or manifest_version or "")
                raw_sk = manifest.get("sklearn_version")
                trained_sklearn_version = str(raw_sk).strip() if raw_sk else None
                model_file = manifest.get("model_file")
                if model_file:
                    self._verify_artifact(MODEL_DIR / model_file, manifest.get("model_sha256"), "model")
                    scaler_file = manifest.get("scaler_file")
                    if scaler_file:
                        self._verify_artifact(MODEL_DIR / scaler_file, manifest.get("scaler_sha256"), "scaler")
                    hash_ok = True
        except Exception:
            hash_ok = False

        if not self.is_loaded and hash_ok:
            try:
                self.load()
            except Exception:
                pass

        from .stage2 import get_stage2_health_status

        sklearn_version_match = bool(
            trained_sklearn_version and runtime_sklearn_version == trained_sklearn_version
        )
        return {
            "loaded": bool(self.is_loaded),
            "manifest": spec,
            "version": self._model_version if self.is_loaded else manifest_version,
            "hash_ok": bool(hash_ok),
            "runtime_sklearn_version": runtime_sklearn_version,
            "trained_sklearn_version": trained_sklearn_version,
            "sklearn_version_match": sklearn_version_match,
            "stage2": get_stage2_health_status(),
        }

    def load(self, manifest_name: Optional[str] = None) -> bool:
        """
        Load model and scaler from MODEL_MANIFEST (default: suricata16_manifest.json).
        Verifies SHA-256 before calling joblib.load(). Raises ModelArtifactError
        and logs CRITICAL on missing or tampered artifacts unless MODEL_ALLOW_FALLBACK=true.
        """
        import json
        import joblib

        self._reset_loaded_state()
        spec = (manifest_name or self._desired_manifest_spec()).strip()
        manifest_path = Path(spec)
        if not manifest_path.is_absolute():
            manifest_path = MODEL_DIR / manifest_path

        try:
            if not manifest_path.exists():
                raise ModelArtifactError(f"[ML] Model manifest not found: {manifest_path}")

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            model_file = manifest.get("model_file")
            if not model_file:
                raise ModelArtifactError(
                    f"[ML] Manifest '{manifest_path.name}' missing 'model_file' entry."
                )
            model_path = MODEL_DIR / model_file
            self._verify_artifact(model_path, manifest.get("model_sha256"), "model")

            scaler_file = manifest.get("scaler_file")
            scaler_path = (MODEL_DIR / scaler_file) if scaler_file else None
            if scaler_path is not None:
                self._verify_artifact(scaler_path, manifest.get("scaler_sha256"), "scaler")

            # Safe to unpickle now that SHA-256 hashes matched
            self._model = joblib.load(model_path)
            self._configure_single_thread(self._model)
            self._scaler = joblib.load(scaler_path) if scaler_path is not None else None
            self._feature_cols = list(manifest["features"])
            self._class_names = list(manifest["classes"])
            self._benign_class = str(manifest.get("benign_class", self._class_names[0]))
            self._taxonomy = str(manifest.get("taxonomy", "cic7"))
            self._dataset_src = str(manifest.get("dataset", "CIC-IDS2017"))
            self._model_version = str(manifest.get("version", "v3.0"))
            self._manifest_spec = spec
            self._explainer = None
            logger.info(
                f"[ML] Manifest '{manifest_path.name}' loaded ({len(self._feature_cols)} features, "
                f"version={self._model_version})"
            )
            return True
        except ModelArtifactError as exc:
            self._reset_loaded_state()
            logger.critical(str(exc))
            if not self._allow_fallback():
                raise
            logger.warning("[ML] MODEL_ALLOW_FALLBACK=true — attempting legacy model fallback.")
        except Exception as exc:
            self._reset_loaded_state()
            msg = f"[ML] Manifest '{manifest_path}' load failed: {exc}"
            logger.critical(msg)
            if not self._allow_fallback():
                raise ModelArtifactError(msg) from exc
            logger.warning("[ML] MODEL_ALLOW_FALLBACK=true — attempting legacy model fallback.")

        # Explicit opt-in Fallback 1: Legacy CIC-IDS2017 20-feature model
        if CIC_MODEL_PATH.exists():
            try:
                self._model  = joblib.load(CIC_MODEL_PATH)
                if hasattr(self._model, "n_jobs"):
                    self._model.n_jobs = 1
                self._scaler = joblib.load(CIC_SCALER_PATH) if CIC_SCALER_PATH.exists() else None
                self._feature_cols = CIC_FEATURE_COLUMNS
                self._class_names  = list(ATTACK_CLASSES.values())
                self._benign_class = "NORMAL"
                self._taxonomy     = "nsl5"
                self._dataset_src  = "CIC-IDS2017"
                self._model_version = "v2.0"
                self._manifest_spec = spec
                self._explainer = None
                logger.info(f"[ML] CIC-IDS2017 model loaded from {CIC_MODEL_PATH}")
                return True
            except Exception as exc:
                logger.warning(f"[ML] CIC model load failed ({exc}), falling back to NSL-KDD")

        # Explicit opt-in Fallback 2: NSL-KDD
        if NSL_MODEL_PATH.exists():
            try:
                self._model  = joblib.load(NSL_MODEL_PATH)
                if hasattr(self._model, "n_jobs"):
                    self._model.n_jobs = 1
                self._scaler = joblib.load(NSL_SCALER_PATH) if NSL_SCALER_PATH.exists() else None
                self._feature_cols = NSL_FEATURE_COLUMNS
                self._class_names  = list(ATTACK_CLASSES.values())
                self._benign_class = "NORMAL"
                self._taxonomy     = "nsl5"
                self._dataset_src  = "NSL-KDD"
                self._model_version = "v1.0"
                self._manifest_spec = spec
                self._explainer = None
                logger.info(f"[ML] NSL-KDD model loaded from {NSL_MODEL_PATH}")
                return True
            except Exception as exc:
                logger.error(f"[ML] NSL-KDD model load failed: {exc}")
                return False

        logger.critical(f"[ML] No model available in {MODEL_DIR}.")
        return False

    @property
    def is_loaded(self) -> bool:
        return self._model is not None and self._manifest_spec == self._desired_manifest_spec()

    @property
    def benign_class(self) -> str:
        return self._benign_class

    @property
    def dataset_source(self) -> str:
        return self._dataset_src

    @property
    def required_feature_columns(self) -> List[str]:
        return list(self._feature_cols)

    def _normalize_feature_keys(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Accept both canonical snake_case keys and raw cic_features.json headers."""
        normalized = dict(features)
        for raw_name, canonical_name in CIC_RAW_HEADER_ALIASES.items():
            if raw_name in normalized and canonical_name not in normalized:
                normalized[canonical_name] = normalized[raw_name]
        return normalized

    def get_missing_features(self, features: Dict[str, Any]) -> List[str]:
        """Return expected model feature names absent or None in ``features``."""
        normalized = self._normalize_feature_keys(features)
        return [
            col for col in self._feature_cols
            if col not in normalized or normalized[col] is None
        ]

    # ── Inference ─────────────────────────────────────────────────────────────

    def _proba_to_map(self, proba: np.ndarray) -> Dict[str, float]:
        model_classes = getattr(self._model, "classes_", None)
        out: Dict[str, float] = {cname: 0.0 for cname in self._class_names}
        for i, p in enumerate(proba):
            raw_idx = int(model_classes[i]) if model_classes is not None else i
            if 0 <= raw_idx < len(self._class_names):
                out[self._class_names[raw_idx]] = float(p)
        return out

    def get_last_rf_probs(self, expected_label: str, expected_conf: float) -> Optional[Dict[str, float]]:
        """Return cached RF probability map if matching the immediately preceding predict()."""
        tls = getattr(self, "_last_predict_tls", None)
        if tls is None:
            return None
        cached = getattr(tls, "last", None)
        if cached is not None:
            lbl, conf, pmap = cached
            if lbl == expected_label and abs(float(conf) - float(expected_conf)) <= 1e-9:
                return pmap
        return None

    def predict_proba_map(self, features: Dict[str, Any]) -> Dict[str, float]:
        """Return {class_name: prob} map for the current loaded RF model."""
        if not self.is_loaded:
            self.load()
        if not self.is_loaded:
            return {}
        vector = self._build_feature_vector(features)
        if self._scaler:
            vector = self._scaler.transform(vector)
        proba = self._model.predict_proba(vector)[0]
        return self._proba_to_map(proba)

    def predict(self, features: Dict[str, Any]) -> Tuple[str, float]:
        """
        Run inference on a feature dictionary.

        Returns:
            (predicted_class_label, confidence_score)
        """
        if not self.is_loaded:
            self.load()
        if not self.is_loaded:
            return "UNKNOWN", 0.0

        start = time.perf_counter()
        try:
            vector = self._build_feature_vector(features)
            if self._scaler:
                vector = self._scaler.transform(vector)
            proba = self._model.predict_proba(vector)[0]
            max_idx    = int(np.argmax(proba))
            confidence = float(proba[max_idx])
            model_classes = getattr(self._model, "classes_", None)
            raw_cls_idx = int(model_classes[max_idx]) if model_classes is not None else max_idx
            label = (
                self._class_names[raw_cls_idx]
                if 0 <= raw_cls_idx < len(self._class_names)
                else "UNKNOWN"
            )
            self._last_predict_tls.last = (label, confidence, self._proba_to_map(proba))
            elapsed_ms = (time.perf_counter() - start) * 1000
            logger.debug(
                f"[ML] {self._dataset_src}: {label} ({confidence:.3f}) in {elapsed_ms:.1f}ms"
            )
            return label, confidence
        except Exception as exc:
            logger.error(f"[ML] Inference error: {exc}")
            return "UNKNOWN", 0.0

    # ── SHAP Explainability ───────────────────────────────────────────────────

    def warmup_shap(self) -> bool:
        """Optionally pre-import shap and build TreeExplainer in a background thread."""
        try:
            import shap

            with self._explainer_lock:
                if not self.is_loaded:
                    self.load()
                if not self.is_loaded:
                    return False
                if self._explainer is None:
                    self._explainer = shap.TreeExplainer(
                        self._unwrap_tree_estimator(self._model),
                        feature_perturbation="tree_path_dependent",
                    )
                    logger.info(
                        f"[ML] SHAP warmup complete for {self._dataset_src} model"
                    )
            return True
        except Exception as exc:
            logger.warning(f"[ML] SHAP warmup skipped: {exc}")
            return False

    def maybe_start_shap_warmup(self) -> bool:
        """Start background SHAP warmup thread only when SHAP_WARMUP env is truthy (default false)."""
        raw = os.environ.get("SHAP_WARMUP", "")
        if not raw.strip():
            try:
                from django.conf import settings as django_settings
                if django_settings.configured:
                    raw = str(getattr(django_settings, "SHAP_WARMUP", "") or "")
            except Exception:
                raw = ""
        if str(raw).strip().lower() not in {"1", "true", "yes", "on"}:
            return False
        t = threading.Thread(target=self.warmup_shap, name="cybershield-shap-warmup", daemon=True)
        t.start()
        return True

    def explain(self, features: Dict[str, Any], top_n: int = 10) -> List[Dict]:
        """
        Compute SHAP feature contributions for a single prediction.

        Returns a ranked list of top_n features:
            [{"feature": str, "value": float, "shap_value": float, "direction": "increases_risk"|"decreases_risk"}]

        This is designed to be called ASYNCHRONOUSLY from a Celery task after
        the main predict() call, so it does not block the inference latency path.
        """
        if not self.is_loaded:
            self.load()
        if not self.is_loaded:
            return []

        try:
            import shap

            # Build SHAP explainer once; cache per process
            with self._explainer_lock:
                if self._explainer is None:
                    self._explainer = shap.TreeExplainer(
                        self._unwrap_tree_estimator(self._model),
                        feature_perturbation="tree_path_dependent",
                    )
                    logger.info(f"[ML] SHAP TreeExplainer initialised for {self._dataset_src} model")

            normalized = self._normalize_feature_keys(features)
            vector = self._build_feature_vector(normalized)
            if self._scaler:
                vector = self._scaler.transform(vector)

            shap_values = self._explainer.shap_values(vector)

            # Use the class with highest probability (same as predict)
            proba = self._model.predict_proba(vector)[0]
            class_idx = int(np.argmax(proba))

            if isinstance(shap_values, list):
                # Legacy SHAP multi-class output: list of (n_samples, n_features) arrays
                sv = np.asarray(shap_values[class_idx])[0]
            else:
                arr = np.asarray(shap_values)
                if arr.ndim == 3:
                    # Modern SHAP (>=0.45) multi-class output: (n_samples, n_features, n_classes)
                    sv = arr[0, :, class_idx]
                elif arr.ndim == 2:
                    sv = arr[0]
                else:
                    sv = arr.reshape(-1)

            # Build ranked explanation
            ranked_indices = np.argsort(np.abs(sv))[::-1][:top_n]
            explanation = []
            for idx in ranked_indices:
                feat_name = self._feature_cols[idx] if idx < len(self._feature_cols) else f"feature_{idx}"
                shap_val  = float(sv[idx])
                raw_val = normalized.get(feat_name, 0.0)
                explanation.append({
                    "feature":    feat_name,
                    "value":      float(0.0 if raw_val is None else raw_val),
                    "shap_value": round(shap_val, 5),
                    "direction":  "increases_risk" if shap_val > 0 else "decreases_risk",
                })
            return explanation

        except ImportError:
            logger.warning("[ML] SHAP not installed — skipping explanation. pip install shap")
            return []
        except Exception as exc:
            logger.error(f"[ML] SHAP explanation error: {exc}")
            return []

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _build_feature_vector(self, features: Dict[str, Any]) -> np.ndarray:
        """Build a numpy feature vector in model column order, warning on missing features."""
        normalized = self._normalize_feature_keys(features)
        missing = [
            col for col in self._feature_cols
            if col not in normalized or normalized[col] is None
        ]
        if missing:
            logger.warning(
                f"[ML] {self._dataset_src} inference missing {len(missing)} feature(s) "
                f"(substituting 0.0 for vector shape): {missing}"
            )
        row = [
            0.0 if (col not in normalized or normalized[col] is None)
            else float(normalized[col])
            for col in self._feature_cols
        ]
        return np.array([row])

    def get_model_info(self) -> Dict[str, Any]:
        """Return metadata about the loaded model."""
        if not self.is_loaded:
            return {"loaded": False}
        return {
            "loaded":         True,
            "version":        self._model_version,
            "dataset_source": self._dataset_src,
            "model_type":     type(self._model).__name__,
            "n_estimators":   getattr(self._model, "n_estimators", None),
            "feature_count":  len(self._feature_cols),
            "manifest":       self._manifest_spec,
            "taxonomy":       self._taxonomy,
            "benign_class":   self._benign_class,
            "classes":        list(self._class_names),
            "cic_model_available": CIC_MODEL_PATH.exists(),
            "nsl_model_available": NSL_MODEL_PATH.exists(),
        }

    # Keep backward compat alias
    FEATURE_COLUMNS = NSL_FEATURE_COLUMNS


# Global singleton
classifier = IntrusionClassifier()
classifier.maybe_start_shap_warmup()

# Convenience aliases (used in feature extraction)
FEATURE_COLUMNS = NSL_FEATURE_COLUMNS
ATTACK_CLASSES  = ATTACK_CLASSES
