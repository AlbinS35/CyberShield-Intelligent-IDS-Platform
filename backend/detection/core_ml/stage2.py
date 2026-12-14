"""
Stage-2 Hybrid CNN-BiLSTM Runtime & Per-Host Sliding Window Buffer.

Loads the ONNX CNN-BiLSTM model through a SHA-256-verified JSON manifest
(raising ModelArtifactError on missing/corrupt artifacts with no silent fallback),
maintains the last (W - 1) scaled feature vectors per (tenant, source IP) in Redis
with a 10-minute TTL and a 50k-host in-memory LRU fallback, and routes flows
deterministically using rf_only, policy1, or policy2 from cascade_config.json.
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

from .inference import MODEL_DIR, IntrusionClassifier, ModelArtifactError

logger = logging.getLogger("cybershield.ml.stage2")

DEFAULT_CASCADE_CONFIG = "cascade_config.json"
DEFAULT_BUFFER_TTL_SECONDS = 600
DEFAULT_LRU_MAX_HOSTS = 50_000


def _resolve_model_path(spec: str | Path) -> Path:
    p = Path(spec)
    return p if p.is_absolute() else (MODEL_DIR / p)


def _softmax(logits: np.ndarray) -> np.ndarray:
    x = logits.astype(np.float64)
    x = x - np.max(x)
    exp = np.exp(x)
    return (exp / np.sum(exp)).astype(np.float32)


def build_window_and_mask(
    history_vectors: Sequence[Sequence[float] | np.ndarray],
    current_vector: Sequence[float] | np.ndarray,
    window_size: int = 10,
    n_features: int = 16,
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Build (1, W, F) float32 window and (1, W) float32 mask left-padded with zeros,
    matching ml_pipeline.seq_data.LazyHostSequenceDataset exactly.
    """
    max_hist = max(0, int(window_size) - 1)
    hist_slice = list(history_vectors)[-max_hist:] if max_hist > 0 else []
    seq = hist_slice + [current_vector]
    k = len(seq)

    window = np.zeros((1, int(window_size), int(n_features)), dtype=np.float32)
    mask = np.zeros((1, int(window_size)), dtype=np.float32)
    if k > 0:
        window[0, int(window_size) - k :, :] = np.asarray(seq, dtype=np.float32)
        mask[0, int(window_size) - k :] = 1.0
    return window, mask


class HostWindowBuffer:
    """
    Stores the last (W - 1) scaled flow vectors per (tenant, src_ip) in Redis
    with a 10-minute TTL, falling back to an in-memory bounded LRU (cap 50,000 hosts)
    whenever Redis is unavailable. Never raises on storage/network errors.
    """

    def __init__(
        self,
        max_history: int = 9,
        ttl_seconds: int = DEFAULT_BUFFER_TTL_SECONDS,
        max_hosts_lru: int = DEFAULT_LRU_MAX_HOSTS,
        redis_client: Any = None,
        redis_url: Optional[str] = None,
    ):
        self.max_history = max(1, int(max_history))
        self.ttl_seconds = max(1, int(ttl_seconds))
        self.max_hosts_lru = max(1, int(max_hosts_lru))

        self._lock = threading.Lock()
        self._lru: OrderedDict[str, Tuple[float, List[List[float]]]] = OrderedDict()
        self._redis_client = redis_client
        self._explicit_redis_url = redis_url
        self._redis_down_until = 0.0
        self._redis_cooldown_seconds = 30.0

    @staticmethod
    def _host_key(tenant: Any, src_ip: str) -> str:
        tid = str(getattr(tenant, "id", tenant) or "global")
        ip_str = str(src_ip or "unknown").strip() or "unknown"
        return f"cs:stage2:win:{tid}:{ip_str}"

    def _get_redis(self):
        now_mono = time.monotonic()
        if now_mono < self._redis_down_until:
            return None
        if self._redis_client is not None:
            return self._redis_client

        url = self._explicit_redis_url
        if url is None:
            url = os.environ.get("REDIS_URL", "").strip()
            if not url:
                try:
                    from django.conf import settings as django_settings
                    if django_settings.configured:
                        cfg = getattr(django_settings, "CACHES", {}).get("default", {})
                        loc = str(cfg.get("LOCATION", "") or "").strip()
                        if loc.startswith(("redis://", "rediss://")):
                            url = loc
                except Exception:
                    url = ""
        if not url:
            return None

        try:
            import redis
            kwargs: Dict[str, Any] = {
                "socket_connect_timeout": 0.5,
                "socket_timeout": 0.5,
                "decode_responses": True,
            }
            if url.startswith("rediss://"):
                kwargs["ssl_cert_reqs"] = None
            self._redis_client = redis.from_url(url, **kwargs)
            return self._redis_client
        except Exception as exc:
            self._mark_redis_down(exc)
            return None

    def _mark_redis_down(self, exc: Exception) -> None:
        self._redis_down_until = time.monotonic() + self._redis_cooldown_seconds
        logger.warning("HostWindowBuffer Redis unavailable; using in-memory LRU: %s", exc)

    def _lru_get(self, key: str) -> List[List[float]]:
        now_mono = time.monotonic()
        with self._lock:
            entry = self._lru.get(key)
            if entry is None:
                return []
            ts, vecs = entry
            if (now_mono - ts) > self.ttl_seconds:
                del self._lru[key]
                return []
            self._lru.move_to_end(key)
            return [list(v) for v in vecs]

    def _lru_set(self, key: str, vecs: List[List[float]]) -> None:
        now_mono = time.monotonic()
        with self._lock:
            self._lru[key] = (now_mono, vecs[-self.max_history :])
            self._lru.move_to_end(key)
            while len(self._lru) > self.max_hosts_lru:
                self._lru.popitem(last=False)

    def get_history(self, tenant: Any, src_ip: str) -> List[List[float]]:
        key = self._host_key(tenant, src_ip)
        client = self._get_redis()
        if client is not None:
            try:
                raw = client.get(key)
                if raw:
                    parsed = json.loads(raw)
                    if isinstance(parsed, list):
                        return [list(map(float, row)) for row in parsed[-self.max_history :]]
                return []
            except Exception as exc:
                self._mark_redis_down(exc)
        return self._lru_get(key)

    def append(self, tenant: Any, src_ip: str, vector: Sequence[float] | np.ndarray) -> List[List[float]]:
        key = self._host_key(tenant, src_ip)
        vec_list = [float(v) for v in vector]
        current = self.get_history(tenant, src_ip)
        updated = (current + [vec_list])[-self.max_history :]

        # Keep LRU updated too so seamless continuity holds if Redis later fails
        self._lru_set(key, updated)

        client = self._get_redis()
        if client is not None:
            try:
                client.setex(key, self.ttl_seconds, json.dumps(updated))
            except Exception as exc:
                self._mark_redis_down(exc)
        return updated


class Stage2Runtime:
    """
    Deterministic Stage-2 hybrid cascade scorer (RF + ONNX CNN-BiLSTM).
    """

    def __init__(
        self,
        cascade_config_path: str | Path = DEFAULT_CASCADE_CONFIG,
        manifest_path: Optional[str | Path] = None,
        window_buffer: Optional[HostWindowBuffer] = None,
    ):
        self.cascade_config_path = _resolve_model_path(cascade_config_path)
        self._override_manifest_path = _resolve_model_path(manifest_path) if manifest_path else None
        self._custom_buffer = window_buffer

        self._lock = threading.Lock()
        self._session = None
        self._config: Dict[str, Any] = {}
        self._manifest: Dict[str, Any] = {}
        self._buffer: Optional[HostWindowBuffer] = window_buffer
        self._loaded = False

        self._window_size = 10
        self._class_order: List[str] = []
        self._feature_order: List[str] = []
        self._mean_f64: Optional[np.ndarray] = None
        self._std_f64: Optional[np.ndarray] = None

    @property
    def is_loaded(self) -> bool:
        return self._loaded and self._session is not None

    @property
    def feature_order(self) -> List[str]:
        return list(self._feature_order)

    @property
    def class_order(self) -> List[str]:
        return list(self._class_order)

    @property
    def window_size(self) -> int:
        return self._window_size

    @property
    def buffer(self) -> HostWindowBuffer:
        if self._buffer is None:
            self._buffer = self._custom_buffer or HostWindowBuffer()
        return self._buffer

    def load(self) -> "Stage2Runtime":
        with self._lock:
            if not self.cascade_config_path.exists():
                raise ModelArtifactError(
                    f"[Stage2] Missing cascade config: {self.cascade_config_path}"
                )
            cfg = json.loads(self.cascade_config_path.read_text(encoding="utf-8"))

            m_path = self._override_manifest_path or _resolve_model_path(cfg["onnx_manifest"])
            if not m_path.exists():
                raise ModelArtifactError(f"[Stage2] Missing ONNX manifest: {m_path}")
            manifest = json.loads(m_path.read_text(encoding="utf-8"))

            onnx_path = m_path.parent / manifest["onnx_file"]
            IntrusionClassifier._verify_artifact(
                onnx_path, manifest.get("onnx_sha256"), "onnx_model"
            )

            import onnxruntime as ort

            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 1
            opts.inter_op_num_threads = 1
            session = ort.InferenceSession(
                str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"]
            )

            self._config = cfg
            self._manifest = manifest
            self._session = session
            self._window_size = int(cfg["window_size"])
            self._class_order = list(cfg["class_order"])
            self._feature_order = list(cfg["feature_order"])
            self._mean_f64 = np.asarray(cfg["scaler_mean"], dtype=np.float64)
            std_arr = np.asarray(cfg["scaler_std"], dtype=np.float64)
            self._std_f64 = np.where(std_arr == 0.0, 1.0, std_arr)

            if self._custom_buffer is not None:
                self._buffer = self._custom_buffer
            else:
                self._buffer = HostWindowBuffer(
                    max_history=max(1, self._window_size - 1),
                    ttl_seconds=int(cfg.get("buffer_ttl_seconds", DEFAULT_BUFFER_TTL_SECONDS)),
                )
            self._loaded = True
            return self

    def _extract_and_scale(
        self, features16: Dict[str, Any] | Sequence[float] | np.ndarray
    ) -> Optional[np.ndarray]:
        if features16 is None:
            return None

        vals: List[float] = []
        if isinstance(features16, dict):
            for col in self._feature_order:
                if col not in features16 or features16[col] is None:
                    return None
                try:
                    v = float(features16[col])
                except (TypeError, ValueError):
                    return None
                if not math.isfinite(v):
                    return None
                vals.append(v)
        else:
            if len(features16) != len(self._feature_order):
                return None
            for raw in features16:
                if raw is None:
                    return None
                try:
                    v = float(raw)
                except (TypeError, ValueError):
                    return None
                if not math.isfinite(v):
                    return None
                vals.append(v)

        assert self._mean_f64 is not None and self._std_f64 is not None
        x_f32 = np.asarray(vals, dtype=np.float32)
        scaled = ((x_f32.astype(np.float64) - self._mean_f64) / self._std_f64).astype(np.float32)
        return scaled

    def _normalize_rf_probs(self, rf_probs: Dict[str, float] | Sequence[float] | np.ndarray) -> np.ndarray:
        if isinstance(rf_probs, dict):
            arr = np.asarray([float(rf_probs.get(c, 0.0)) for c in self._class_order], dtype=np.float32)
        else:
            arr = np.asarray(rf_probs, dtype=np.float32).reshape(-1)
        if arr.shape != (len(self._class_order),):
            raise ValueError(
                f"Expected {len(self._class_order)} RF probabilities, got shape {arr.shape}"
            )
        return arr

    def _should_accept_rf(self, rf_label: str, rf_conf: float, policy_name: str) -> bool:
        if policy_name == "rf_only":
            return True
        if policy_name == "policy1":
            p1 = self._config["policy1"]
            return (rf_label in set(p1["rf_accept_classes"])) and (rf_conf >= float(p1["threshold"]))
        if policy_name == "policy2":
            p2 = self._config["policy2"]
            return (rf_label in set(p2["routed_classes"])) and (rf_conf >= float(p2["threshold"]))
        raise ValueError(f"Unknown Stage-2 policy '{policy_name}'; expected rf_only, policy1, or policy2")

    def _run_cnn(self, window: np.ndarray, mask: np.ndarray) -> np.ndarray:
        assert self._session is not None
        logits = self._session.run(
            ["logits"],
            {"window": window.astype(np.float32, copy=False), "mask": mask.astype(np.float32, copy=False)},
        )[0]
        return _softmax(logits[0])

    def score(
        self,
        tenant: Any,
        src_ip: Optional[str],
        features16: Optional[Dict[str, Any] | Sequence[float] | np.ndarray],
        rf_probs: Dict[str, float] | Sequence[float] | np.ndarray,
        policy: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Score a flow using policy (`rf_only`, `policy1`, `policy2`).

        Incomplete features are NEVER buffered and return UNSCORED with confidence=None.
        Complete features update HostWindowBuffer and route between RF and ONNX CNN-BiLSTM.
        """
        if not self.is_loaded:
            self.load()

        scaled_vec = self._extract_and_scale(features16) if features16 is not None else None
        if scaled_vec is None:
            return {
                "label": "UNSCORED",
                "confidence": None,
                "route": "rf",
                "features_incomplete": True,
            }

        host_ip = str(src_ip or "unknown")
        prior = self.buffer.get_history(tenant, host_ip)
        window, mask = build_window_and_mask(
            prior,
            scaled_vec,
            window_size=self._window_size,
            n_features=len(self._feature_order),
        )
        self.buffer.append(tenant, host_ip, scaled_vec)

        rf_arr = self._normalize_rf_probs(rf_probs)
        rf_idx = int(np.argmax(rf_arr))
        rf_label = self._class_order[rf_idx]
        rf_conf = float(rf_arr[rf_idx])

        active_policy = (
            policy
            or os.environ.get("STAGE2_POLICY", "").strip()
            or str(self._config.get("default_policy", "policy1"))
        ).lower()

        if self._should_accept_rf(rf_label, rf_conf, active_policy):
            return {
                "label": rf_label,
                "confidence": rf_conf,
                "route": "rf",
                "features_incomplete": False,
                "probabilities": [float(v) for v in rf_arr],
            }

        cnn_probs = self._run_cnn(window, mask)
        cnn_idx = int(np.argmax(cnn_probs))
        return {
            "label": self._class_order[cnn_idx],
            "confidence": float(cnn_probs[cnn_idx]),
            "route": "cnn",
            "features_incomplete": False,
            "probabilities": [float(v) for v in cnn_probs],
        }

    def score_shadow(
        self,
        tenant: Any,
        src_ip: Optional[str],
        features16: Optional[Dict[str, Any] | Sequence[float] | np.ndarray],
        rf_probs: Dict[str, float] | Sequence[float] | np.ndarray,
    ) -> Optional[Dict[str, Any]]:
        """
        Evaluate rf_only, policy1, and policy2 from a single buffer update and
        at most one CNN ONNX forward pass. Returns None if features are incomplete.
        """
        if not self.is_loaded:
            self.load()

        scaled_vec = self._extract_and_scale(features16) if features16 is not None else None
        if scaled_vec is None:
            return None

        host_ip = str(src_ip or "unknown")
        prior = self.buffer.get_history(tenant, host_ip)
        window, mask = build_window_and_mask(
            prior,
            scaled_vec,
            window_size=self._window_size,
            n_features=len(self._feature_order),
        )
        self.buffer.append(tenant, host_ip, scaled_vec)

        rf_arr = self._normalize_rf_probs(rf_probs)
        rf_idx = int(np.argmax(rf_arr))
        rf_label = self._class_order[rf_idx]
        rf_conf = float(rf_arr[rf_idx])
        rf_outcome = {"label": rf_label, "confidence": rf_conf, "route": "rf"}

        accept_p1 = self._should_accept_rf(rf_label, rf_conf, "policy1")
        accept_p2 = self._should_accept_rf(rf_label, rf_conf, "policy2")

        cnn_outcome: Optional[Dict[str, Any]] = None
        cnn_probs_vec: Optional[List[float]] = None
        if not (accept_p1 and accept_p2):
            cnn_probs = self._run_cnn(window, mask)
            cnn_idx = int(np.argmax(cnn_probs))
            cnn_probs_vec = [float(v) for v in cnn_probs]
            cnn_outcome = {
                "label": self._class_order[cnn_idx],
                "confidence": float(cnn_probs[cnn_idx]),
                "route": "cnn",
            }

        res: Dict[str, Any] = {
            "mode": "shadow",
            "rf_only": dict(rf_outcome),
            "policy1": dict(rf_outcome) if accept_p1 else dict(cnn_outcome),
            "policy2": dict(rf_outcome) if accept_p2 else dict(cnn_outcome),
        }
        if cnn_probs_vec is not None:
            res["cnn_probs"] = cnn_probs_vec
        return res


def get_stage2_mode() -> str:
    """Return STAGE2_MODE in {'off', 'shadow', 'active'} (default 'off')."""
    raw = os.environ.get("STAGE2_MODE")
    if raw is None or raw.strip() == "":
        try:
            from django.conf import settings as django_settings
            if django_settings.configured and hasattr(django_settings, "STAGE2_MODE"):
                raw = getattr(django_settings, "STAGE2_MODE")
        except Exception:
            raw = "off"
    mode = str(raw or "off").strip().lower()
    return mode if mode in {"off", "shadow", "active"} else "off"


def get_stage2_policy() -> str:
    """Return STAGE2_POLICY in {'policy1', 'policy2'} (default 'policy1')."""
    raw = os.environ.get("STAGE2_POLICY")
    if raw is None or raw.strip() == "":
        try:
            from django.conf import settings as django_settings
            if django_settings.configured and hasattr(django_settings, "STAGE2_POLICY"):
                raw = getattr(django_settings, "STAGE2_POLICY")
        except Exception:
            raw = "policy1"
    pol = str(raw or "policy1").strip().lower()
    return pol if pol in {"policy1", "policy2"} else "policy1"


def get_stage2_health_status() -> Dict[str, Any]:
    """Return Stage-2 health summary (mode, loaded, hash_ok, policy)."""
    mode = get_stage2_mode()
    policy = get_stage2_policy()
    hash_ok = False
    try:
        cfg_path = stage2_runtime.cascade_config_path
        if cfg_path.exists():
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            m_path = stage2_runtime._override_manifest_path or _resolve_model_path(cfg["onnx_manifest"])
            if m_path.exists():
                manifest = json.loads(m_path.read_text(encoding="utf-8"))
                onnx_path = m_path.parent / manifest["onnx_file"]
                IntrusionClassifier._verify_artifact(
                    onnx_path, manifest.get("onnx_sha256"), "onnx_model"
                )
                hash_ok = True
    except Exception:
        hash_ok = False

    if mode in ("shadow", "active") and hash_ok and not stage2_runtime.is_loaded:
        try:
            stage2_runtime.load()
        except Exception:
            pass

    return {
        "mode": mode,
        "loaded": bool(stage2_runtime.is_loaded),
        "hash_ok": bool(hash_ok),
        "policy": policy,
    }


stage2_runtime = Stage2Runtime()
