"""Resilient Redis cache backend that degrades cleanly to LocMemCache during outages."""

import logging
import threading
import time
from django.core.cache.backends.locmem import LocMemCache
from django.core.cache.backends.redis import RedisCache

try:
    from redis.exceptions import RedisError
except ImportError:  # pragma: no cover
    RedisError = Exception  # type: ignore

logger = logging.getLogger("cybershield.cache")

_LOG_LOCK = threading.Lock()
_LAST_ERROR_LOG_MONO = 0.0
_LOG_INTERVAL_SECONDS = 60.0


def _log_redis_outage_once(exc: Exception) -> None:
    global _LAST_ERROR_LOG_MONO
    now = time.monotonic()
    with _LOG_LOCK:
        if now - _LAST_ERROR_LOG_MONO < _LOG_INTERVAL_SECONDS:
            return
        _LAST_ERROR_LOG_MONO = now
    logger.warning(f"[Cache] Redis unreachable, degrading to LocMemCache (logged max 1/min): {exc}")


class ResilientRedisCache(RedisCache):
    """RedisCache subclass that bounds socket timeouts and falls back to LocMemCache on outage."""

    def __init__(self, server, params):
        opts = dict(params.get("OPTIONS") or {})
        opts.setdefault("socket_connect_timeout", 2)
        opts.setdefault("socket_timeout", 2)
        patched_params = dict(params)
        patched_params["OPTIONS"] = opts
        super().__init__(server, patched_params)
        self._fallback = LocMemCache("cybershield-redis-fallback", {})

    def _call(self, method_name: str, *args, **kwargs):
        method = getattr(super(), method_name)
        try:
            return method(*args, **kwargs)
        except (RedisError, OSError, TimeoutError) as exc:
            _log_redis_outage_once(exc)
            return getattr(self._fallback, method_name)(*args, **kwargs)

    def get(self, key, default=None, version=None):
        return self._call("get", key, default=default, version=version)

    def set(self, key, value, timeout=..., version=None):
        if timeout is ...:
            return self._call("set", key, value, version=version)
        return self._call("set", key, value, timeout=timeout, version=version)

    def add(self, key, value, timeout=..., version=None):
        if timeout is ...:
            return self._call("add", key, value, version=version)
        return self._call("add", key, value, timeout=timeout, version=version)

    def delete(self, key, version=None):
        return self._call("delete", key, version=version)

    def incr(self, key, delta=1, version=None):
        return self._call("incr", key, delta=delta, version=version)

    def decr(self, key, delta=1, version=None):
        return self._call("decr", key, delta=delta, version=version)

    def has_key(self, key, version=None):
        return self._call("has_key", key, version=version)

    def touch(self, key, timeout=..., version=None):
        if timeout is ...:
            return self._call("touch", key, version=version)
        return self._call("touch", key, timeout=timeout, version=version)
