"""Unit tests for Redis outage graceful degradation in cache and WebSocket broadcast."""

import logging
from types import SimpleNamespace
from unittest.mock import patch

from django.test import SimpleTestCase
from redis.exceptions import ConnectionError as RedisConnectionError


class RedisOutageResilienceTest(SimpleTestCase):
    def test_resilient_redis_cache_falls_back_to_locmem_and_rate_limits_warning(self):
        from cybershield_core import cache_backend
        from django.core.cache.backends.redis import RedisCache

        backend = cache_backend.ResilientRedisCache("redis://unresolvable.invalid:6379/0", {})
        cache_backend._LAST_ERROR_LOG_MONO = 0.0

        with patch.object(RedisCache, "set", side_effect=RedisConnectionError("dns fail")), patch.object(
            RedisCache, "get", side_effect=RedisConnectionError("dns fail")
        ):
            with self.assertLogs("cybershield.cache", level="WARNING") as cm:
                backend.set("throttle_key", [1, 2], timeout=60)
                val = backend.get("throttle_key", [])
                backend.set("throttle_key_2", [3], timeout=60)
                val2 = backend.get("throttle_key_2", [])

        self.assertEqual(val, [1, 2])
        self.assertEqual(val2, [3])
        self.assertEqual(len(cm.output), 1)

    def test_circuit_breaker_skips_redis_for_30s_after_failure_then_retries(self):
        from cybershield_core import cache_backend
        from django.core.cache.backends.redis import RedisCache

        backend = cache_backend.ResilientRedisCache("redis://unresolvable.invalid:6379/0", {})
        cache_backend._LAST_ERROR_LOG_MONO = 0.0
        now = [100.0]

        with patch.object(cache_backend.time, "monotonic", side_effect=lambda: now[0]):
            with patch.object(RedisCache, "get", side_effect=RedisConnectionError("down")) as mock_get:
                # Call 1 trips the 30s circuit
                self.assertEqual(backend.get("k", "dflt"), "dflt")
                self.assertEqual(mock_get.call_count, 1)

                # Subsequent calls within 30s skip Redis entirely
                now[0] = 110.0
                backend.set("k", "cached_val", timeout=30)
                self.assertEqual(backend.get("k", "dflt"), "cached_val")
                self.assertEqual(mock_get.call_count, 1)

            # After 30s elapse, Redis is retried cleanly
            now[0] = 131.0
            with patch.object(RedisCache, "get", return_value="from_redis") as mock_get2:
                self.assertEqual(backend.get("k", "dflt"), "from_redis")
                self.assertEqual(mock_get2.call_count, 1)

    def test_broadcast_alert_times_out_and_logs_max_once_per_minute(self):
        from detection import tasks as det_tasks

        det_tasks._LAST_WS_FAIL_LOG_MONO = 0.0

        class SlowLayer:
            async def group_send(self, *args, **kwargs):
                raise RedisConnectionError("redis down")

        with patch("channels.layers.get_channel_layer", return_value=SlowLayer()), patch(
            "detection.serializers.AlertSerializer", return_value=SimpleNamespace(data={"id": "1"})
        ):
            with self.assertLogs("cybershield.detection.tasks", level="WARNING") as cm:
                det_tasks._broadcast_alert(SimpleNamespace(tenant_id="t1", id="a1"))
                det_tasks._broadcast_alert(SimpleNamespace(tenant_id="t1", id="a2"))

        self.assertEqual(len(cm.output), 1)
