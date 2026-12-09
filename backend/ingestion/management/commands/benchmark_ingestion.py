"""
Reproducible Burst-Load Ingestion Benchmark Harness (Phase 2, Week 2).

Compares:
  1. Legacy HTTP-coupled / eager per-event ingestion
  2. Redis Streams pipelined XADD + consumer-group XREADGROUP batch ingestion

Usage:
    python manage.py benchmark_ingestion --events 100 --batch-size 50 --json
"""

import json
import statistics
import time
import uuid
from typing import Any, Dict, List

from django.core.management.base import BaseCommand
from django.db import transaction

from authentication.models import Tenant
from ingestion.models import NetworkEvent, TenantChainHead
from ingestion.streams import (
    consume_stream_batch,
    get_redis_client,
    publish_telemetry_batch,
)
from ingestion.tasks import ingest_suricata_event
from ingestion.utils import verify_event_chain


class InMemoryRedisStream:
    """
    Deterministic in-process Redis Streams adapter used automatically when
    no live Redis server is reachable (e.g. offline CI/sandbox runs).
    """

    def __init__(self):
        self.streams: Dict[str, List[tuple]] = {}
        self.groups: Dict[tuple, Dict[str, Any]] = {}
        self._seq = 0

    def pipeline(self, transaction: bool = False):
        return _InMemoryPipeline(self)

    def xgroup_create(self, stream_key: str, group_name: str, id: str = "0", mkstream: bool = True):
        key = (stream_key, group_name)
        if key in self.groups:
            raise RuntimeError("BUSYGROUP Consumer Group name already exists")
        if mkstream and stream_key not in self.streams:
            self.streams[stream_key] = []
        self.groups[key] = {"cursor": 0, "pending": {}, "consumers": set()}

    def xadd(self, stream_key: str, fields: Dict[str, Any], maxlen: int = 10000, approximate: bool = True) -> str:
        self._seq += 1
        entry_id = f"{int(time.time() * 1000)}-{self._seq}"
        buf = self.streams.setdefault(stream_key, [])
        buf.append((entry_id, dict(fields)))
        if maxlen and len(buf) > maxlen:
            del buf[0 : len(buf) - maxlen]
        return entry_id

    def xreadgroup(self, group_name: str, consumer_name: str, streams: Dict[str, str], count: int = 50, block: int = 0):
        out = []
        for stream_key in streams:
            grp = self.groups.get((stream_key, group_name))
            if grp is None:
                continue
            grp["consumers"].add(consumer_name)
            buf = self.streams.get(stream_key, [])
            cursor = grp["cursor"]
            slice_entries = buf[cursor : cursor + count]
            if slice_entries:
                grp["cursor"] = cursor + len(slice_entries)
                for eid, flds in slice_entries:
                    grp["pending"][eid] = (consumer_name, time.monotonic() * 1000.0, flds)
                out.append((stream_key, slice_entries))
        return out

    def xack(self, stream_key: str, group_name: str, *ids: str) -> int:
        grp = self.groups.get((stream_key, group_name))
        if not grp:
            return 0
        acked = 0
        for eid in ids:
            if eid in grp["pending"]:
                del grp["pending"][eid]
                acked += 1
        return acked

    def xautoclaim(self, stream_key: str, group_name: str, consumer_name: str, min_idle_time: int = 60000, start_id: str = "0-0", count: int = 50):
        grp = self.groups.get((stream_key, group_name))
        if not grp:
            return ("0-0", [])
        now_ms = time.monotonic() * 1000.0
        claimed = []
        for eid, (_owner, ts_ms, flds) in list(grp["pending"].items()):
            if now_ms - ts_ms >= min_idle_time:
                grp["pending"][eid] = (consumer_name, now_ms, flds)
                claimed.append((eid, flds))
                if len(claimed) >= count:
                    break
        return ("0-0", claimed)

    def xlen(self, stream_key: str) -> int:
        return len(self.streams.get(stream_key, []))

    def xinfo_groups(self, stream_key: str) -> List[Dict[str, Any]]:
        res = []
        for (sk, gname), grp in self.groups.items():
            if sk == stream_key:
                res.append({
                    "name": gname,
                    "pending": len(grp["pending"]),
                    "consumers": len(grp["consumers"]),
                    "lag": max(0, len(self.streams.get(sk, [])) - grp["cursor"]),
                })
        return res


class _InMemoryPipeline:
    def __init__(self, backend: InMemoryRedisStream):
        self._backend = backend
        self._ops = []

    def xadd(self, *args, **kwargs):
        self._ops.append((args, kwargs))

    def execute(self):
        return [self._backend.xadd(*args, **kwargs) for args, kwargs in self._ops]


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


def _sample_suricata_events(count: int, seed_prefix: str) -> List[Dict[str, Any]]:
    events = []
    for i in range(count):
        events.append({
            "event_id": f"{seed_prefix}-{i}",
            "proto": "TCP",
            "src_ip": f"198.51.100.{(i % 200) + 1}",
            "dest_ip": "10.0.1.15",
            "src_port": 40000 + (i % 10000),
            "dest_port": 443,
            "alert": {"signature": f"ET BENCHMARK Probe {i}", "severity": 2},
            "flow": {
                "duration": 0.25,
                "pkts_toserver": 8,
                "pkts_toclient": 4,
                "bytes_toserver": 1024,
                "bytes_toclient": 512,
            },
            "tcp": {"syn": True, "ack": True},
        })
    return events


class Command(BaseCommand):
    help = "Run reproducible burst ingestion benchmark comparing eager Celery vs Redis Streams."

    def add_arguments(self, parser):
        parser.add_argument("--events", type=int, default=50, help="Number of synthetic events per mode.")
        parser.add_argument("--batch-size", type=int, default=25, help="Consumer batch size.")
        parser.add_argument("--mode", choices=["both", "eager", "streams"], default="both")
        parser.add_argument("--require-live-redis", action="store_true", help="Fail instead of falling back to InMemoryRedisStream if Redis is down.")
        parser.add_argument("--json", action="store_true", help="Print JSON output.")

    def handle(self, *args, **options):
        n_events = max(1, options["events"])
        batch_size = max(1, options["batch_size"])
        mode = options["mode"]
        require_live = options["require_live_redis"]

        slug = f"bench-{uuid.uuid4().hex[:8]}"
        tenant = Tenant.objects.create(name=f"Benchmark {slug}", slug=slug)
        results: Dict[str, Any] = {"events_per_mode": n_events, "batch_size": batch_size}

        try:
            if mode in ("both", "eager"):
                results["eager"] = self._run_eager_bench(tenant, n_events)

            if mode in ("both", "streams"):
                client, backend_kind = self._resolve_redis_client(require_live)
                results["streams_backend"] = backend_kind
                results["redis_streams"] = self._run_streams_bench(tenant, n_events, batch_size, client)
        finally:
            with transaction.atomic():
                NetworkEvent.objects.filter(tenant=tenant).delete()
                TenantChainHead.objects.filter(tenant=tenant).delete()
                tenant.delete()

        if options["json"]:
            self.stdout.write(json.dumps(results, indent=2))
        else:
            for name in ("eager", "redis_streams"):
                if name in results:
                    m = results[name]
                    self.stdout.write(
                        f"[{name}] total={m['total_events']} persisted={m['persisted']} "
                        f"drop_rate={m['drop_rate_pct']}% enqueue_eps={m.get('enqueue_eps', 'n/a')} "
                        f"e2e_eps={m['end_to_end_eps']} p95_ms={m['p95_ms']} chain_valid={m['chain_valid']}"
                    )

    @staticmethod
    def _resolve_redis_client(require_live: bool):
        try:
            client = get_redis_client()
            client.ping()
            return client, "live_redis"
        except Exception:
            if require_live:
                raise
            return InMemoryRedisStream(), "in_memory_stream_fallback"

    @staticmethod
    def _run_eager_bench(tenant: Tenant, n_events: int) -> Dict[str, Any]:
        payloads = _sample_suricata_events(n_events, f"eager-{uuid.uuid4().hex[:6]}")
        latencies_ms: List[float] = []
        t0 = time.perf_counter()
        for ev in payloads:
            s0 = time.perf_counter()
            ingest_suricata_event(str(tenant.id), ev)
            latencies_ms.append((time.perf_counter() - s0) * 1000.0)
        elapsed_s = max(1e-6, time.perf_counter() - t0)

        persisted = NetworkEvent.objects.filter(tenant=tenant).count()
        chain_check = verify_event_chain(tenant)
        NetworkEvent.objects.filter(tenant=tenant).delete()
        TenantChainHead.objects.filter(tenant=tenant).delete()

        return {
            "total_events": n_events,
            "persisted": persisted,
            "dropped": max(0, n_events - persisted),
            "drop_rate_pct": round(max(0, n_events - persisted) * 100.0 / n_events, 2),
            "total_seconds": round(elapsed_s, 3),
            "end_to_end_eps": round(persisted / elapsed_s, 2),
            "p50_ms": round(statistics.median(latencies_ms), 2) if latencies_ms else 0.0,
            "p95_ms": _percentile(latencies_ms, 95),
            "chain_valid": chain_check["valid"],
        }

    @staticmethod
    def _run_streams_bench(tenant: Tenant, n_events: int, batch_size: int, client) -> Dict[str, Any]:
        stream_key = f"cybershield:bench:{uuid.uuid4().hex[:8]}"
        group_name = f"bench-grp-{uuid.uuid4().hex[:6]}"
        payloads = _sample_suricata_events(n_events, f"stream-{uuid.uuid4().hex[:6]}")

        t_pub0 = time.perf_counter()
        publish_telemetry_batch(
            tenant_id=str(tenant.id),
            events=payloads,
            event_source="SURICATA",
            client=client,
            stream_key=stream_key,
            maxlen=max(1000, n_events * 2),
        )
        enqueue_s = max(1e-6, time.perf_counter() - t_pub0)

        batch_latencies_ms: List[float] = []
        t_con0 = time.perf_counter()
        while True:
            b0 = time.perf_counter()
            res = consume_stream_batch(
                consumer_name="bench-worker-1",
                batch_size=batch_size,
                block_ms=1,
                client=client,
                stream_key=stream_key,
                group_name=group_name,
                dispatch_async=False,
            )
            if res["consumed"] == 0:
                break
            batch_latencies_ms.append((time.perf_counter() - b0) * 1000.0)
        consume_s = max(1e-6, time.perf_counter() - t_con0)
        total_s = enqueue_s + consume_s

        persisted = NetworkEvent.objects.filter(tenant=tenant).count()
        chain_check = verify_event_chain(tenant)

        return {
            "total_events": n_events,
            "persisted": persisted,
            "dropped": max(0, n_events - persisted),
            "drop_rate_pct": round(max(0, n_events - persisted) * 100.0 / n_events, 2),
            "enqueue_seconds": round(enqueue_s, 4),
            "enqueue_eps": round(n_events / enqueue_s, 2),
            "consume_seconds": round(consume_s, 3),
            "end_to_end_eps": round(persisted / total_s, 2),
            "p50_ms": round(statistics.median(batch_latencies_ms), 2) if batch_latencies_ms else 0.0,
            "p95_ms": _percentile(batch_latencies_ms, 95),
            "chain_valid": chain_check["valid"],
        }
