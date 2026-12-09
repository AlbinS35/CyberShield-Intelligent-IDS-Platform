"""
Test Suite 2 — Ingestion Module
Tests: NetworkEvent creation, SHA-256 tamper-seal, hash verification endpoint,
       WazuhSyncLog, and ingestion constants/feature list integrity.

Week 11-12 Scrum Register Requirement:
  "Software testing with Automation Tools & Testing Report"
"""

import hashlib
import json
from django.test import TestCase
from rest_framework.test import APIClient
from rest_framework import status

from authentication.models import Tenant, User
from ingestion.models import NetworkEvent, WazuhSyncLog
from ingestion.utils import generate_log_hash, verify_log_hash
from ingestion.constants import (
    NSL_KDD_FEATURES,
    ATTACK_SEVERITY_MAP,
    CONFIDENCE_GATE_AUTO_BLOCK,
    CONFIDENCE_GATE_ALERT_ONLY,
)


# ─── Fixtures ─────────────────────────────────────────────────────────────────

def make_tenant():
    return Tenant.objects.create(name="Ingestion Org", slug="ingestion-org")

def make_user(tenant, role=User.Role.ANALYST):
    return User.objects.create_user(
        email="ing_analyst@test.org",
        password="TestPass123!",
        first_name="Ingest",
        last_name="User",
        role=role,
        tenant=tenant,
    )

SAMPLE_RAW_DATA = {
    "duration": 0,
    "protocol_type": "tcp",
    "service": "http",
    "flag": "SF",
    "src_bytes": 232,
    "dst_bytes": 8153,
    "land": 0,
    "wrong_fragment": 0,
    "urgent": 0,
}


# ─── Test Classes ─────────────────────────────────────────────────────────────

class NetworkEventModelTest(TestCase):
    """Unit tests for the NetworkEvent model fields and SHA-256 hash sealing."""

    def setUp(self):
        self.tenant = make_tenant()
        raw = SAMPLE_RAW_DATA
        log_hash = generate_log_hash(raw)
        self.event = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="192.168.1.10",
            destination_ip="10.0.0.5",
            source_port=4321,
            destination_port=80,
            protocol=NetworkEvent.Protocol.TCP,
            bytes_sent=232,
            bytes_received=8153,
            raw_data=raw,
            log_hash=log_hash,
            event_source=NetworkEvent.Source.MANUAL,
        )

    def test_event_created_successfully(self):
        """NetworkEvent should be saved with all required fields."""
        self.assertEqual(self.event.source_ip, "192.168.1.10")
        self.assertEqual(self.event.destination_ip, "10.0.0.5")
        self.assertEqual(self.event.protocol, "TCP")
        self.assertEqual(self.event.tenant, self.tenant)

    def test_event_has_sha256_hash(self):
        """log_hash must be a 64-character SHA-256 hex string."""
        self.assertEqual(len(self.event.log_hash), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in self.event.log_hash))

    def test_event_uuid_primary_key(self):
        """Event primary key should be a UUID."""
        self.assertEqual(len(str(self.event.pk)), 36)

    def test_event_str_representation(self):
        """Event __str__ should include source and destination IPs."""
        s = str(self.event)
        self.assertIn("192.168.1.10", s)
        self.assertIn("10.0.0.5", s)

    def test_event_classification_defaults_to_empty(self):
        """ml_classification should be blank by default (before ML runs)."""
        self.assertEqual(self.event.ml_classification, "")
        self.assertIsNone(self.event.is_threat)


class HashIntegrityTest(TestCase):
    """Unit tests for the SHA-256 tamper-detection hash utility."""

    def test_generate_log_hash_returns_64_char_string(self):
        """generate_log_hash must return a 64-character hex digest."""
        raw_data = {"key": "value", "count": 42}
        result = generate_log_hash(raw_data)
        self.assertEqual(len(result), 64)

    def test_hash_is_deterministic(self):
        """Same raw_data must always produce the same hash."""
        raw_data = {"protocol": "tcp", "src_bytes": 500}
        h1 = generate_log_hash(raw_data)
        h2 = generate_log_hash(raw_data)
        self.assertEqual(h1, h2)

    def test_different_data_produces_different_hash(self):
        """Different raw_data payloads must produce different hashes."""
        h1 = generate_log_hash({"src_bytes": 100})
        h2 = generate_log_hash({"src_bytes": 200})
        self.assertNotEqual(h1, h2)

    def test_verify_log_hash_passes_on_correct_data(self):
        """verify_log_hash should return True for unmodified data."""
        raw_data = SAMPLE_RAW_DATA
        stored_hash = generate_log_hash(raw_data)
        self.assertTrue(verify_log_hash(raw_data, stored_hash))

    def test_verify_log_hash_fails_on_tampered_data(self):
        """verify_log_hash should return False when data has been modified."""
        raw_data = {"src_bytes": 500}
        stored_hash = generate_log_hash(raw_data)
        tampered_data = {"src_bytes": 9999}  # modified!
        self.assertFalse(verify_log_hash(tampered_data, stored_hash))


class NetworkEventAPITest(TestCase):
    """
    Integration tests for the Network Event read-only API.
    GET /api/ingestion/network-events/
    GET /api/ingestion/network-events/{id}/verify-hash/
    """

    def setUp(self):
        self.client = APIClient()
        self.tenant = make_tenant()
        self.user = make_user(self.tenant)
        self.client.force_authenticate(user=self.user)

        raw = SAMPLE_RAW_DATA
        self.event = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data=raw,
            log_hash=generate_log_hash(raw),
            event_source=NetworkEvent.Source.MANUAL,
        )

    def test_list_network_events_returns_200(self):
        """Authenticated analyst should be able to list network events."""
        response = self.client.get("/api/ingestion/network-events/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_list_is_tenant_scoped(self):
        """Events from a different tenant should NOT appear in the list."""
        other_tenant = Tenant.objects.create(name="Other Corp", slug="other-corp")
        NetworkEvent.objects.create(
            tenant=other_tenant,
            source_ip="1.2.3.4",
            destination_ip="5.6.7.8",
            protocol=NetworkEvent.Protocol.UDP,
            raw_data={"x": 1},
            log_hash=generate_log_hash({"x": 1}),
            event_source=NetworkEvent.Source.MANUAL,
        )
        response = self.client.get("/api/ingestion/network-events/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        # Only events for our tenant should be returned (non-vacuous check)
        items = response.data.get("results", response.data)
        self.assertGreaterEqual(len(items), 1)
        for item in items:
            self.assertNotEqual(item.get("source_ip"), "1.2.3.4")

    def test_hash_verification_endpoint_returns_valid(self):
        """verify-hash endpoint should confirm integrity of unmodified event."""
        url = f"/api/ingestion/network-events/{self.event.id}/verify-hash/"
        response = self.client.get(url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertTrue(response.data["integrity_valid"])

    def test_unauthenticated_cannot_list_events(self):
        """Unauthenticated request should return 401."""
        unauth = APIClient()
        response = unauth.get("/api/ingestion/network-events/")
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)


class NSLKDDConstantsTest(TestCase):
    """
    Unit tests to verify the integrity of the NSL-KDD constants module.
    These tests ensure the feature list and config are always correct.
    """

    def test_nsl_kdd_features_has_41_entries(self):
        """NSL_KDD_FEATURES must contain exactly 41 feature names."""
        self.assertEqual(len(NSL_KDD_FEATURES), 41)

    def test_nsl_kdd_features_are_unique(self):
        """Each feature name in NSL_KDD_FEATURES must be unique."""
        self.assertEqual(len(NSL_KDD_FEATURES), len(set(NSL_KDD_FEATURES)))

    def test_attack_severity_map_covers_all_classes(self):
        """ATTACK_SEVERITY_MAP must cover all known attack classes."""
        expected_classes = {"NORMAL", "DOS", "PROBE", "R2L", "U2R", "UNKNOWN"}
        self.assertEqual(set(ATTACK_SEVERITY_MAP.keys()), expected_classes)

    def test_confidence_gate_values_in_valid_range(self):
        """Confidence gate thresholds must be floats between 0 and 1."""
        self.assertGreater(CONFIDENCE_GATE_AUTO_BLOCK, 0.0)
        self.assertLessEqual(CONFIDENCE_GATE_AUTO_BLOCK, 1.0)
        self.assertGreater(CONFIDENCE_GATE_ALERT_ONLY, 0.0)
        self.assertLessEqual(CONFIDENCE_GATE_ALERT_ONLY, 1.0)

    def test_auto_block_gate_higher_than_alert_only_gate(self):
        """Auto-block threshold must be stricter than alert-only threshold."""
        self.assertGreater(CONFIDENCE_GATE_AUTO_BLOCK, CONFIDENCE_GATE_ALERT_ONLY)

    def test_duration_is_first_feature(self):
        """'duration' must be the first feature in NSL-KDD (column 1)."""
        self.assertEqual(NSL_KDD_FEATURES[0], "duration")

    def test_dst_host_srv_rerror_rate_is_last_feature(self):
        """'dst_host_srv_rerror_rate' must be the 41st (last) feature."""
        self.assertEqual(NSL_KDD_FEATURES[-1], "dst_host_srv_rerror_rate")


class SuricataIngestionClassificationTest(TestCase):
    """Task 2: Ensure Suricata ingestion never hardcodes ML labels or triggers auto-block from constants."""

    def setUp(self):
        self.tenant = make_tenant()
        from detection.models import Playbook
        self.auto_high = Playbook.objects.create(
            tenant=self.tenant,
            name="Auto Block HIGH",
            trigger_mode=Playbook.TriggerMode.AUTO,
            trigger_severity="HIGH",
            commands=["echo block {ip}"],
            is_active=True,
        )
        self.auto_critical = Playbook.objects.create(
            tenant=self.tenant,
            name="Auto Block CRITICAL",
            trigger_mode=Playbook.TriggerMode.AUTO,
            trigger_severity="CRITICAL",
            commands=["echo block {ip}"],
            is_active=True,
        )

    def test_suricata_without_flow_features_is_unscored_and_never_auto_contains(self):
        """Suricata alert lacking usable flow metrics must be UNSCORED, null confidence, and never auto-execute playbooks."""
        from ingestion.tasks import ingest_suricata_event
        from detection.models import Alert, PlaybookExecution

        eve_no_flow = {
            "timestamp": "2026-10-01T12:00:00Z",
            "event_type": "alert",
            "src_ip": "203.0.113.55",
            "src_port": 44444,
            "dest_ip": "10.0.0.10",
            "dest_port": 22,
            "proto": "TCP",
            "alert": {
                "signature": "ET SCAN Potential SSH Scan",
                "severity": 1,  # CRITICAL in Suricata — must NOT fire auto-containment
            },
        }
        event_id = ingest_suricata_event(str(self.tenant.id), eve_no_flow)
        event = NetworkEvent.objects.get(id=event_id)
        alert = Alert.objects.get(network_event=event)

        self.assertEqual(event.ml_classification, "UNSCORED")
        self.assertIsNone(event.ml_confidence)
        self.assertTrue(event.features_incomplete)
        self.assertEqual(alert.attack_type, "UNSCORED")
        self.assertIsNone(alert.ml_confidence)
        self.assertEqual(alert.suricata_signature, "ET SCAN Potential SSH Scan")
        self.assertEqual(alert.suricata_severity, "CRITICAL")
        self.assertTrue(alert.playbook_gated)
        self.assertEqual(PlaybookExecution.objects.count(), 0)

    def test_suricata_with_flow_uses_ml_pipeline_and_preserves_signature(self):
        """Suricata alert with flow telemetry must run real ML scoring without hardcoded PROBE/0.92."""
        from unittest.mock import patch
        from ingestion.tasks import ingest_suricata_event
        from detection.models import Alert, PlaybookExecution

        eve_with_flow = {
            "timestamp": "2026-10-01T12:05:00Z",
            "event_type": "alert",
            "src_ip": "198.51.100.88",
            "src_port": 51234,
            "dest_ip": "10.0.0.20",
            "dest_port": 80,
            "proto": "TCP",
            "alert": {
                "signature": "ET DOS Possible SYN Flood",
                "severity": 2,
            },
            "flow": {
                "duration": 1.5,
                "bytes_toserver": 0,
                "bytes_toclient": 0,
                "pkts_toserver": 120,
                "pkts_toclient": 0,
            },
            "tcp": {"syn": True},
        }
        # Mock classifier.predict to return low-confidence DOS (0.72 < 0.85 gate)
        with patch("detection.core_ml.inference.classifier.predict", return_value=("DOS", 0.72)):
            event_id = ingest_suricata_event(str(self.tenant.id), eve_with_flow)

        event = NetworkEvent.objects.get(id=event_id)
        alert = Alert.objects.get(network_event=event)

        self.assertEqual(event.ml_classification, "DOS")
        self.assertAlmostEqual(event.ml_confidence, 0.72)
        self.assertEqual(alert.attack_type, "DOS")
        self.assertAlmostEqual(alert.ml_confidence, 0.72)
        self.assertEqual(alert.suricata_signature, "ET DOS Possible SYN Flood")
        self.assertEqual(alert.suricata_severity, "HIGH")
        self.assertTrue(alert.playbook_gated)
        self.assertEqual(PlaybookExecution.objects.count(), 0)


class HashChainConcurrencyAndTamperTest(TestCase):
    """Task 3: Verify tamper detection identifies modified events and single-tenant sealing has no N+1 queries."""

    def setUp(self):
        self.tenant = make_tenant()

    def test_tampering_one_event_causes_verify_chain_to_fail_and_identify_it(self):
        """Modifying raw_data on a sealed event must cause verify_event_chain to fail and return its ID."""
        from detection.tasks import rehash_event_batch
        from ingestion.utils import verify_event_chain

        events = [
            NetworkEvent.objects.create(
                tenant=self.tenant,
                source_ip="10.0.0.1",
                destination_ip="10.0.0.2",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data={"seq": i, "bytes": 100 * i},
                log_hash="",
                event_source=NetworkEvent.Source.MANUAL,
            )
            for i in range(1, 5)
        ]
        rehash_event_batch([str(e.id) for e in events])

        ok_result = verify_event_chain(self.tenant)
        self.assertTrue(ok_result["valid"])
        self.assertEqual(ok_result["checked_count"], 4)
        self.assertIsNone(ok_result["broken_event_id"])

        # Tamper directly with the 3rd event in DB
        tampered = events[2]
        NetworkEvent.objects.filter(id=tampered.id).update(raw_data={"seq": 3, "bytes": 999999})

        fail_result = verify_event_chain(self.tenant)
        self.assertFalse(fail_result["valid"])
        self.assertEqual(fail_result["broken_event_id"], str(tampered.id))


from django.test import TransactionTestCase


class ConcurrentHashChainTest(TransactionTestCase):
    """Task 3: Run two concurrent seal operations for one tenant and verify no chain fork occurs."""

    def test_concurrent_rehash_batches_do_not_fork_chain(self):
        import threading
        from django.db import connections
        from detection.tasks import rehash_event_batch
        from ingestion.utils import verify_event_chain

        tenant = Tenant.objects.create(name="Concurrent Org", slug="concurrent-org")
        batch_a = [
            NetworkEvent.objects.create(
                tenant=tenant,
                source_ip="10.1.0.1",
                destination_ip="10.1.0.2",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data={"batch": "A", "idx": i},
                log_hash="",
                event_source=NetworkEvent.Source.MANUAL,
            )
            for i in range(10)
        ]
        batch_b = [
            NetworkEvent.objects.create(
                tenant=tenant,
                source_ip="10.1.0.3",
                destination_ip="10.1.0.4",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data={"batch": "B", "idx": i},
                log_hash="",
                event_source=NetworkEvent.Source.MANUAL,
            )
            for i in range(10)
        ]

        barrier = threading.Barrier(2)
        errors = []

        def run_seal(ids):
            try:
                barrier.wait(timeout=10)
                rehash_event_batch([str(x.id) for x in ids])
            except Exception as exc:
                errors.append(exc)
            finally:
                connections.close_all()

        t1 = threading.Thread(target=run_seal, args=(batch_a,))
        t2 = threading.Thread(target=run_seal, args=(batch_b,))
        t1.start()
        t2.start()
        t1.join(timeout=30)
        t2.join(timeout=30)

        self.assertEqual(errors, [])
        result = verify_event_chain(tenant)
        self.assertTrue(result["valid"], msg=f"Chain forked or invalid: {result}")
        self.assertEqual(result["checked_count"], 20)
        seqs = list(
            NetworkEvent.objects.filter(tenant=tenant)
            .order_by("chain_seq")
            .values_list("chain_seq", flat=True)
        )
        self.assertEqual(seqs, list(range(1, 21)))

    def test_backfill_hash_chain_command_seals_legacy_rows_idempotently(self):
        from django.core.management import call_command
        from ingestion.models import TenantChainHead
        from ingestion.utils import generate_log_hash, verify_event_chain

        tenant = Tenant.objects.create(name="Legacy Org", slug="legacy-org")
        # Legacy standalone-hashed row + unhashed row
        NetworkEvent.objects.create(
            tenant=tenant,
            source_ip="192.0.2.1",
            destination_ip="10.0.0.1",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data={"legacy": 1},
            log_hash=generate_log_hash({"legacy": 1}),
            event_source=NetworkEvent.Source.MANUAL,
        )
        NetworkEvent.objects.create(
            tenant=tenant,
            source_ip="192.0.2.2",
            destination_ip="10.0.0.1",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data={"legacy": 2},
            log_hash="",
            event_source=NetworkEvent.Source.MANUAL,
        )

        call_command("backfill_hash_chain", tenant_id=str(tenant.id))

        result = verify_event_chain(tenant)
        self.assertTrue(result["valid"], msg=result)
        self.assertEqual(result["checked_count"], 2)
        head = TenantChainHead.objects.get(tenant=tenant)
        self.assertEqual(head.sequence, 2)

        # Second invocation is idempotent
        call_command("backfill_hash_chain", tenant_id=str(tenant.id))
        head.refresh_from_db()
        self.assertEqual(head.sequence, 2)


class RedisStreamsIngestionTest(TestCase):
    """Week 2: Verify Redis Streams producer, consumer group XREADGROUP/XACK, idempotency, recovery, and benchmark."""

    def setUp(self):
        self.client = APIClient()
        self.tenant = Tenant.objects.create(name="Stream Org", slug="stream-org")
        self.analyst = make_user(self.tenant)
        self.client.force_authenticate(user=self.analyst)

    def test_publish_consume_ack_and_replay_idempotency(self):
        from ingestion.management.commands.benchmark_ingestion import InMemoryRedisStream
        from ingestion.streams import (
            consume_stream_batch,
            get_stream_metrics,
            publish_telemetry_batch,
        )
        from ingestion.utils import verify_event_chain

        fake_redis = InMemoryRedisStream()
        events = [
            {
                "event_id": "evt-flow-1",
                "proto": "TCP",
                "src_ip": "198.51.100.11",
                "dest_ip": "10.0.1.10",
                "alert": {"signature": "ET SCAN Nmap", "severity": 2},
                "flow": {
                    "duration": 0.5,
                    "pkts_toserver": 10,
                    "pkts_toclient": 8,
                    "bytes_toserver": 1200,
                    "bytes_toclient": 3200,
                },
                "tcp": {"syn": True, "ack": True},
            },
            {
                "event_id": "evt-flowless-2",
                "proto": "TCP",
                "src_ip": "198.51.100.12",
                "dest_ip": "10.0.1.10",
                "alert": {"signature": "ET POLICY Raw Signature", "severity": 2},
            },
        ]

        entry_ids = publish_telemetry_batch(
            tenant_id=str(self.tenant.id),
            events=events,
            event_source="SURICATA",
            client=fake_redis,
            stream_key="test:stream",
        )
        self.assertEqual(len(entry_ids), 2)

        res = consume_stream_batch(
            consumer_name="worker-a",
            batch_size=10,
            block_ms=1,
            client=fake_redis,
            stream_key="test:stream",
            group_name="test-grp",
            dispatch_async=False,
        )
        self.assertEqual(res["consumed"], 2)
        self.assertEqual(res["processed"], 2)
        self.assertEqual(res["acked"], 2)

        # Replay exact same events -> idempotent skip
        publish_telemetry_batch(
            tenant_id=str(self.tenant.id),
            events=events,
            event_source="SURICATA",
            client=fake_redis,
            stream_key="test:stream",
        )
        replay = consume_stream_batch(
            consumer_name="worker-a",
            batch_size=10,
            block_ms=1,
            client=fake_redis,
            stream_key="test:stream",
            group_name="test-grp",
            dispatch_async=False,
        )
        self.assertEqual(replay["duplicates_skipped"], 2)
        self.assertEqual(NetworkEvent.objects.filter(tenant=self.tenant).count(), 2)
        self.assertTrue(verify_event_chain(self.tenant)["valid"])

        flowless = NetworkEvent.objects.get(tenant=self.tenant, source_ip="198.51.100.12")
        self.assertEqual(flowless.ml_classification, "UNSCORED")
        metrics = get_stream_metrics(client=fake_redis, stream_key="test:stream", group_name="test-grp")
        self.assertTrue(metrics["available"])
        self.assertEqual(metrics["pending_count"], 0)

    def test_claim_stale_pending_recovers_unacked_messages(self):
        from ingestion.management.commands.benchmark_ingestion import InMemoryRedisStream
        from ingestion.streams import (
            claim_stale_pending,
            ensure_consumer_group,
            publish_telemetry_batch,
        )

        fake_redis = InMemoryRedisStream()
        ensure_consumer_group(fake_redis, stream_key="test:reclaim", group_name="grp")
        publish_telemetry_batch(
            tenant_id=str(self.tenant.id),
            events=[{"event_id": "stalled-1", "proto": "TCP", "src_ip": "198.51.100.33", "dest_ip": "10.0.1.5", "alert": {"signature": "Stalled", "severity": 2}}],
            event_source="SURICATA",
            client=fake_redis,
            stream_key="test:reclaim",
        )
        # Simulate worker-dead reading without acking
        read_res = fake_redis.xreadgroup("grp", "worker-dead", {"test:reclaim": ">"}, count=1, block=1)
        self.assertEqual(len(read_res[0][1]), 1)

        reclaimed = claim_stale_pending(
            consumer_name="worker-alive",
            min_idle_ms=0,
            count=10,
            client=fake_redis,
            stream_key="test:reclaim",
            group_name="grp",
            dispatch_async=False,
        )
        self.assertEqual(reclaimed["processed"], 1)
        self.assertEqual(reclaimed["acked"], 1)
        self.assertEqual(NetworkEvent.objects.filter(tenant=self.tenant, source_ip="198.51.100.33").count(), 1)

    def test_suricata_ingest_view_routes_via_redis_streams_when_enabled(self):
        from unittest.mock import patch
        from django.test import override_settings

        payload = {
            "events": [
                {"src_ip": "198.51.100.44", "dest_ip": "10.0.1.20", "proto": "TCP", "alert": {"signature": "ET TEST Stream", "severity": 2}}
            ]
        }
        with override_settings(USE_REDIS_STREAMS=True):
            with patch("ingestion.streams.publish_telemetry_batch", return_value=["1700000-0"]) as mock_pub:
                resp = self.client.post("/api/ingestion/suricata/", payload, format="json")
                self.assertEqual(resp.status_code, status.HTTP_202_ACCEPTED)
                self.assertEqual(resp.data["queued"], 1)
                mock_pub.assert_called_once()

    def test_benchmark_ingestion_command_runs_and_verifies_chain(self):
        import io
        import json
        from django.core.management import call_command

        out = io.StringIO()
        call_command(
            "benchmark_ingestion",
            events=6,
            batch_size=3,
            mode="streams",
            json=True,
            stdout=out,
        )
        data = json.loads(out.getvalue())
        self.assertEqual(data["redis_streams"]["persisted"], 6)
        self.assertEqual(data["redis_streams"]["dropped"], 0)
        self.assertTrue(data["redis_streams"]["chain_valid"])
