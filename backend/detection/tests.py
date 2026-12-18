"""
Test Suite 3 — Detection Module
Tests: Alert model CRUD, severity/status choices, ML helper functions,
       feature vector validation, alert API endpoints, and RBAC enforcement.

Week 11-12 Scrum Register Requirement:
  "Software testing with Automation Tools & Testing Report"
"""

from django.test import TestCase
from rest_framework.test import APIClient
from rest_framework import status

from authentication.models import Tenant, User
from ingestion.models import NetworkEvent
from ingestion.utils import generate_log_hash
from detection.models import Alert, Incident, IPBlocklist
from detection.helpers import (
    resolve_severity,
    should_auto_block,
    build_alert_title,
    get_attack_description,
)
from detection.ml_validators import validate_feature_vector, FeatureValidationError


# ─── Fixtures ─────────────────────────────────────────────────────────────────

def make_tenant():
    return Tenant.objects.create(name="Detection Org", slug="detection-org")

def make_user(tenant, role=User.Role.ANALYST, email="det_analyst@test.org"):
    return User.objects.create_user(
        email=email, password="TestPass123!",
        first_name="Det", last_name="User",
        role=role, tenant=tenant,
    )

def make_network_event(tenant):
    raw = {"protocol": "tcp", "src_bytes": 500, "duration": 0}
    return NetworkEvent.objects.create(
        tenant=tenant,
        source_ip="192.168.1.50",
        destination_ip="10.0.0.1",
        protocol=NetworkEvent.Protocol.TCP,
        raw_data=raw,
        log_hash=generate_log_hash(raw),
        event_source=NetworkEvent.Source.MANUAL,
        ml_classification="DOS",
        ml_confidence=0.92,
        is_threat=True,
    )

def make_alert(tenant, user, network_event=None, severity=Alert.Severity.HIGH, attack_type=Alert.AttackType.DOS):
    return Alert.objects.create(
        tenant=tenant,
        title="DoS Attack Detected — 192.168.1.50 → 10.0.0.1",
        description="High-volume SYN flood detected.",
        severity=severity,
        attack_type=attack_type,
        source_ip="192.168.1.50",
        destination_ip="10.0.0.1",
        ml_confidence=0.92,
        network_event=network_event,
    )


# ─── Model Tests ─────────────────────────────────────────────────────────────

class AlertModelTest(TestCase):
    """Unit tests for the Alert model fields, choices, and defaults."""

    def setUp(self):
        self.tenant = make_tenant()
        self.user = make_user(self.tenant)
        self.event = make_network_event(self.tenant)
        self.alert = make_alert(self.tenant, self.user, self.event)

    def test_alert_created_with_correct_fields(self):
        """Alert should be created and persist all fields correctly."""
        self.assertEqual(self.alert.title, "DoS Attack Detected — 192.168.1.50 → 10.0.0.1")
        self.assertEqual(self.alert.severity, "HIGH")
        self.assertEqual(self.alert.attack_type, "DOS")
        self.assertEqual(self.alert.status, Alert.Status.NEW)  # default

    def test_alert_uuid_primary_key(self):
        """Alert PK must be a UUID."""
        self.assertEqual(len(str(self.alert.pk)), 36)

    def test_alert_links_to_network_event(self):
        """Alert should be linked to its triggering NetworkEvent."""
        self.assertEqual(self.alert.network_event, self.event)

    def test_alert_default_status_is_new(self):
        """Newly created alert should have status=NEW."""
        self.assertEqual(self.alert.status, "NEW")

    def test_alert_playbook_gated_default_false(self):
        """playbook_gated should default to False."""
        self.assertFalse(self.alert.playbook_gated)

    def test_alert_str_includes_severity_and_title(self):
        """__str__ should include severity and title."""
        s = str(self.alert)
        self.assertIn("HIGH", s)
        self.assertIn("DoS Attack", s)

    def test_alert_tenant_scoping(self):
        """Alert should be associated with the correct tenant."""
        self.assertEqual(self.alert.tenant.name, "Detection Org")

    def test_alert_severity_choices_are_valid(self):
        """All defined severity choices should be in the valid set."""
        valid = {c[0] for c in Alert.Severity.choices}
        self.assertIn("CRITICAL", valid)
        self.assertIn("HIGH", valid)
        self.assertIn("MEDIUM", valid)
        self.assertIn("LOW", valid)
        self.assertIn("INFO", valid)

    def test_alert_attack_type_choices_are_valid(self):
        """All attack type choices should be correctly defined."""
        valid = {c[0] for c in Alert.AttackType.choices}
        self.assertIn("DOS", valid)
        self.assertIn("PROBE", valid)
        self.assertIn("R2L", valid)
        self.assertIn("U2R", valid)
        self.assertIn("NORMAL", valid)
        self.assertIn("UNKNOWN", valid)


class IncidentModelTest(TestCase):
    """Unit tests for the Incident model and alert grouping."""

    def setUp(self):
        self.tenant = make_tenant()
        self.user = make_user(self.tenant)
        self.alert = make_alert(self.tenant, self.user)
        self.incident = Incident.objects.create(
            tenant=self.tenant,
            title="Sustained DoS Campaign",
            severity=Alert.Severity.CRITICAL,
            lead_analyst=self.user,
        )

    def test_incident_created_with_open_status(self):
        """New incident should default to OPEN status."""
        self.assertEqual(self.incident.status, "OPEN")

    def test_incident_can_add_alert(self):
        """Incident should accept linked alerts via ManyToManyField."""
        self.incident.alerts.add(self.alert)
        self.assertIn(self.alert, self.incident.alerts.all())

    def test_incident_str_contains_title(self):
        """Incident __str__ should contain the title."""
        self.assertIn("Sustained DoS Campaign", str(self.incident))


# ─── Helper Function Tests ────────────────────────────────────────────────────

class SeverityHelperTest(TestCase):
    """Unit tests for resolve_severity() and should_auto_block() helpers."""

    def test_normal_traffic_resolves_to_info(self):
        """NORMAL classification should always resolve to INFO severity."""
        self.assertEqual(resolve_severity("NORMAL", 0.99), "INFO")

    def test_dos_high_confidence_resolves_to_critical(self):
        """DoS with high confidence should resolve to CRITICAL."""
        self.assertEqual(resolve_severity("DOS", 0.95), "CRITICAL")

    def test_probe_resolves_to_medium(self):
        """PROBE classification should resolve to MEDIUM severity."""
        self.assertEqual(resolve_severity("PROBE", 0.90), "MEDIUM")

    def test_r2l_resolves_to_high(self):
        """R2L classification should resolve to HIGH severity."""
        self.assertEqual(resolve_severity("R2L", 0.88), "HIGH")

    def test_u2r_resolves_to_critical(self):
        """U2R privilege escalation should resolve to CRITICAL."""
        self.assertEqual(resolve_severity("U2R", 0.91), "CRITICAL")

    def test_low_confidence_downgrades_severity_to_low(self):
        """Any attack type with confidence < 0.60 should be downgraded to LOW."""
        self.assertEqual(resolve_severity("DOS", 0.55), "LOW")
        self.assertEqual(resolve_severity("U2R", 0.40), "LOW")

    def test_auto_block_triggers_for_high_confidence_critical(self):
        """should_auto_block must return True for DoS with confidence >= 0.85."""
        self.assertTrue(should_auto_block("DOS", 0.92))
        self.assertTrue(should_auto_block("U2R", 0.87))

    def test_auto_block_rejected_for_low_confidence(self):
        """should_auto_block must return False when confidence is below 0.85."""
        self.assertFalse(should_auto_block("DOS", 0.80))
        self.assertFalse(should_auto_block("U2R", 0.70))

    def test_auto_block_rejected_for_probe_medium(self):
        """PROBE resolves to MEDIUM — should NOT trigger auto-block."""
        self.assertFalse(should_auto_block("PROBE", 0.95))

    def test_auto_block_rejected_for_normal_traffic(self):
        """NORMAL traffic should never trigger auto-block."""
        self.assertFalse(should_auto_block("NORMAL", 0.99))


class AlertTitleBuilderTest(TestCase):
    """Unit tests for the build_alert_title() helper."""

    def test_dos_title_format(self):
        """DoS alert title should contain 'Denial of Service' text."""
        title = build_alert_title("DOS", "192.168.1.10", "10.0.0.1")
        self.assertIn("Denial of Service", title)
        self.assertIn("192.168.1.10", title)
        self.assertIn("10.0.0.1", title)

    def test_probe_title_format(self):
        """Probe alert title should mention 'Reconnaissance'."""
        title = build_alert_title("PROBE", "10.0.0.5", "172.16.0.1")
        self.assertIn("Reconnaissance", title)

    def test_none_ips_handled_gracefully(self):
        """None IPs should be replaced with 'Unknown' in the title."""
        title = build_alert_title("R2L", None, None)
        self.assertIn("Unknown", title)

    def test_attack_description_not_empty(self):
        """get_attack_description should return a non-empty string for all types."""
        for attack_type in ["NORMAL", "DOS", "PROBE", "R2L", "U2R", "UNKNOWN"]:
            desc = get_attack_description(attack_type)
            self.assertIsInstance(desc, str)
            self.assertGreater(len(desc), 10)


# ─── ML Validator Tests ───────────────────────────────────────────────────────

class MLFeatureValidatorTest(TestCase):
    """Unit tests for the ML pre-inference feature vector validator."""

    def _full_feature_vector(self, overrides=None):
        """Build a minimal valid 41-feature dict for testing."""
        from ingestion.constants import NSL_KDD_FEATURES
        vec = {f: 0.0 for f in NSL_KDD_FEATURES}
        if overrides:
            vec.update(overrides)
        return vec

    def test_valid_vector_passes_validation(self):
        """A correctly formed 41-feature dict should pass without error."""
        vec = self._full_feature_vector()
        result = validate_feature_vector(vec)
        self.assertEqual(len(result), 41)

    def test_missing_feature_defaults_to_zero_with_warning(self):
        """Legacy NSL-KDD validator defaults missing feature to 0.0 and logs a warning."""
        from ingestion.constants import NSL_KDD_FEATURES
        vec = {f: 1.0 for f in NSL_KDD_FEATURES[:-1]}  # missing last feature
        with self.assertLogs("cybershield.detection.ml_validators", level="WARNING") as cm:
            result = validate_feature_vector(vec)
        self.assertEqual(result[NSL_KDD_FEATURES[-1]], 0.0)
        self.assertTrue(any(NSL_KDD_FEATURES[-1] in msg for msg in cm.output))

    def test_rate_feature_clamped_to_one(self):
        """Rate features exceeding 1.0 must be clamped down to 1.0."""
        vec = self._full_feature_vector({"serror_rate": 5.0})
        result = validate_feature_vector(vec)
        self.assertEqual(result["serror_rate"], 1.0)

    def test_rate_feature_clamped_to_zero(self):
        """Rate features below 0.0 must be clamped up to 0.0."""
        vec = self._full_feature_vector({"rerror_rate": -0.5})
        result = validate_feature_vector(vec)
        self.assertEqual(result["rerror_rate"], 0.0)

    def test_non_negative_feature_clipped(self):
        """Non-negative features with negative values must be clipped to 0."""
        vec = self._full_feature_vector({"src_bytes": -100})
        result = validate_feature_vector(vec)
        self.assertEqual(result["src_bytes"], 0.0)

    def test_non_numeric_feature_raises_error(self):
        """A non-numeric feature value should raise FeatureValidationError."""
        vec = self._full_feature_vector({"duration": "invalid_string"})
        with self.assertRaises(FeatureValidationError):
            validate_feature_vector(vec)

    def test_output_length_always_41(self):
        """Validated output must always have exactly 41 keys."""
        vec = self._full_feature_vector()
        result = validate_feature_vector(vec)
        self.assertEqual(len(result), 41)


# ─── Detection API Tests ──────────────────────────────────────────────────────

class AlertAPITest(TestCase):
    """
    Integration tests for the Alert API endpoints.
    GET  /api/detection/alerts/
    GET  /api/detection/alerts/{id}/
    POST /api/detection/alerts/{id}/escalate/
    """

    def setUp(self):
        self.client = APIClient()
        self.tenant = make_tenant()
        self.user = make_user(self.tenant)
        self.client.force_authenticate(user=self.user)
        self.alert = make_alert(self.tenant, self.user)

    def test_list_alerts_returns_200(self):
        """Authenticated analyst should get 200 from alert list endpoint."""
        response = self.client.get("/api/detection/alerts/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_alert_list_is_tenant_scoped(self):
        """Alerts from another tenant must not appear in the response."""
        other_tenant = Tenant.objects.create(name="Other Corp", slug="other-corp")
        other_user = User.objects.create_user(
            email="other@other.org", password="pass", tenant=other_tenant,
            first_name="O", last_name="T",
        )
        Alert.objects.create(
            tenant=other_tenant,
            title="Other Tenant Alert",
            severity=Alert.Severity.LOW,
            attack_type=Alert.AttackType.PROBE,
            source_ip="1.2.3.4",
            destination_ip="5.6.7.8",
        )
        response = self.client.get("/api/detection/alerts/")
        titles = [
            item["title"]
            for item in response.data.get("results", response.data)
        ]
        self.assertNotIn("Other Tenant Alert", titles)

    def test_alert_detail_returns_correct_data(self):
        """GET /alerts/{id}/ should return the correct alert."""
        response = self.client.get(f"/api/detection/alerts/{self.alert.id}/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["id"], str(self.alert.id))
        self.assertEqual(response.data["attack_type"], "DOS")

    def test_unauthenticated_cannot_list_alerts(self):
        """Unauthenticated user should receive 401 on alert list."""
        unauth = APIClient()
        response = unauth.get("/api/detection/alerts/")
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_escalate_alert_creates_incident(self):
        """POST /alerts/{id}/escalate/ should create a linked Incident."""
        response = self.client.post(
            f"/api/detection/alerts/{self.alert.id}/escalate/",
            {}, format="json"
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("id", response.data)  # Incident ID returned
        # Alert status should now be ESCALATED
        self.alert.refresh_from_db()
        self.assertEqual(self.alert.status, Alert.Status.ESCALATED)

    def test_filter_alerts_by_severity(self):
        """?severity=HIGH filter should return only HIGH severity alerts."""
        Alert.objects.create(
            tenant=self.tenant, title="Low Alert",
            severity=Alert.Severity.LOW,
            attack_type=Alert.AttackType.PROBE,
        )
        response = self.client.get("/api/detection/alerts/?severity=HIGH")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = response.data.get("results", response.data)
        self.assertGreaterEqual(len(results), 1)
        for item in results:
            self.assertEqual(item["severity"], "HIGH")


class FeatureAlignmentTest(TestCase):
    """Task 1: Verify CIC-IDS2017 feature alignment and incomplete telemetry flagging."""

    def setUp(self):
        self.tenant = make_tenant()

    def test_cic_feature_columns_match_cic_features_json(self):
        """CIC_FEATURE_COLUMNS must match cic_features.json length and order."""
        import json
        from pathlib import Path
        from detection.core_ml.inference import CIC_FEATURE_COLUMNS, CIC_RAW_HEADER_ALIASES

        meta_path = Path(__file__).resolve().parent / "core_ml" / "model_bin" / "cic_features.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        expected_canonical = [CIC_RAW_HEADER_ALIASES[h] for h in meta["features"]]
        self.assertEqual(CIC_FEATURE_COLUMNS, expected_canonical)

    def test_complete_cic_feature_dict_produces_valid_prediction(self):
        """Complete 20-feature telemetry should predict cleanly with features_incomplete=False."""
        from detection.core_ml.inference import CIC_FEATURE_COLUMNS, classifier
        from detection.tasks import classify_network_event, extract_features_with_status

        if not classifier.is_loaded:
            classifier.load()

        complete_payload = {
            "ml_features": {
                "flow_duration": 120000.0,
                "fwd_packets": 10.0,
                "bwd_packets": 8.0,
                "src_bytes": 1200.0,
                "dst_bytes": 4800.0,
                "fwd_pkt_len_mean": 120.0,
                "bwd_pkt_len_mean": 600.0,
                "flow_bytes_s": 50000.0,
                "flow_packets_s": 150.0,
                "flow_iat_mean": 7000.0,
                "fwd_iat_mean": 13000.0,
                "bwd_iat_mean": 17000.0,
                "fwd_psh_flags": 1.0,
                "fin_flag_count": 1.0,
                "syn_flag_count": 1.0,
                "rst_flag_count": 0.0,
                "psh_flag_count": 2.0,
                "ack_flag_count": 16.0,
                "urg_flag_count": 0.0,
                "down_up_ratio": 0.8,
            }
        }
        feats, missing = extract_features_with_status(complete_payload, CIC_FEATURE_COLUMNS)
        self.assertEqual(missing, [])

        event = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data=complete_payload,
            log_hash="",
            event_source=NetworkEvent.Source.MANUAL,
        )
        result = classify_network_event(str(event.id))
        event.refresh_from_db()

        self.assertIn(
            result["prediction"],
            {
                "BENIGN", "DOS_DDOS", "PORTSCAN", "BRUTEFORCE", "WEBATTACK", "BOT", "INFILTRATION",
                "NORMAL", "DOS", "PROBE", "R2L", "U2R",
            },
        )
        self.assertGreaterEqual(result["confidence"], 0.0)
        self.assertLessEqual(result["confidence"], 1.0)
        self.assertFalse(event.features_incomplete)
        self.assertEqual(event.missing_features, [])

    def test_incomplete_feature_dict_is_flagged_and_logged(self):
        """Missing telemetry features on cic20 manifest must log a warning and stay UNSCORED."""
        from django.test import override_settings
        from detection.tasks import classify_network_event

        partial_payload = {
            "proto": "TCP",
            "flow": {
                "duration": 2.0,
                "bytes_toserver": 500,
                "bytes_toclient": 1000,
                "pkts_toserver": 5,
                "pkts_toclient": 4,
            },
            "tcp": {"syn": True, "ack": True},
        }
        event = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="198.51.100.10",
            destination_ip="10.0.0.5",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data=partial_payload,
            log_hash="",
            event_source=NetworkEvent.Source.SURICATA,
        )

        with override_settings(MODEL_MANIFEST="cic20_manifest.json"):
            with self.assertLogs("cybershield.detection.tasks", level="WARNING") as cm:
                classify_network_event(str(event.id))

        event.refresh_from_db()
        self.assertTrue(event.features_incomplete)
        self.assertEqual(event.ml_classification, "UNSCORED")
        self.assertIsNone(event.ml_confidence)
        self.assertIn("flow_iat_mean", event.missing_features)
        self.assertIn("fwd_iat_mean", event.missing_features)
        self.assertNotIn("fwd_pkt_len_mean", event.missing_features)  # derived from src_bytes / fwd_packets
        self.assertTrue(any("flow_iat_mean" in msg for msg in cm.output))


class SecurityConfigHardeningTest(TestCase):
    """Task 4: Verify environment-driven settings, Redis cache selection, and throttle hardening."""

    def test_cors_allow_all_origins_disabled_and_throttling_bounded(self):
        from django.conf import settings

        self.assertFalse(getattr(settings, "CORS_ALLOW_ALL_ORIGINS", True))
        self.assertTrue(bool(settings.CORS_ALLOWED_ORIGINS))
        user_rate = settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"]["user"]
        self.assertNotEqual(user_rate, "100000/day")

    def test_cache_config_switches_between_redis_and_locmem(self):
        from cybershield_core.settings import _build_cache_config

        redis_cfg = _build_cache_config("rediss://default:secret@example.upstash.io:6379", is_testing=False)
        self.assertEqual(
            redis_cfg["default"]["BACKEND"],
            "cybershield_core.cache_backend.ResilientRedisCache",
        )
        self.assertEqual(redis_cfg["default"]["OPTIONS"], {"ssl_cert_reqs": None})

        local_cfg = _build_cache_config("", is_testing=False)
        self.assertEqual(
            local_cfg["default"]["BACKEND"],
            "django.core.cache.backends.locmem.LocMemCache",
        )


class BruteForceTenantAttributionTest(TestCase):
    """Task 11: Verify AuditLogMiddleware resolves targeted tenant instead of Tenant.objects.first()."""

    def setUp(self):
        from django.core.cache import cache

        cache.clear()
        self.client = APIClient()
        self.tenant_a = Tenant.objects.create(name="First Org", slug="first-org")
        self.tenant_b = Tenant.objects.create(name="Second Org", slug="second-org")
        self.target_user = User.objects.create_user(
            email="victim@second.org",
            password="CorrectPassword123!",
            first_name="Target",
            last_name="Victim",
            role=User.Role.ANALYST,
            tenant=self.tenant_b,
        )

    def test_brute_force_block_attaches_to_targeted_login_tenant(self):
        """5 failed logins for tenant_b user must attach block to tenant_b, not tenant_a."""
        for _ in range(5):
            resp = self.client.post(
                "/api/auth/login/",
                {"email": "victim@second.org", "password": "WrongPassword!"},
                format="json",
                REMOTE_ADDR="198.51.100.77",
            )
            self.assertEqual(resp.status_code, status.HTTP_401_UNAUTHORIZED)

        from datetime import timedelta
        from django.utils import timezone

        block = IPBlocklist.objects.get(ip_address="198.51.100.77")
        self.assertEqual(block.tenant_id, self.tenant_b.id)
        self.assertFalse(block.is_global)
        self.assertIsNotNone(block.expires_at)
        self.assertGreater(block.expires_at, timezone.now() + timedelta(minutes=25))
        self.assertLessEqual(block.expires_at, timezone.now() + timedelta(minutes=31))

    def test_brute_force_unknown_email_creates_global_null_tenant_block(self):
        """5 failed logins for unresolvable email must use tenant=None, is_global=True."""
        for _ in range(5):
            resp = self.client.post(
                "/api/auth/login/",
                {"email": "nobody@nonexistent.example", "password": "WrongPassword!"},
                format="json",
                REMOTE_ADDR="198.51.100.88",
            )
            self.assertEqual(resp.status_code, status.HTTP_401_UNAUTHORIZED)

        block = IPBlocklist.objects.get(ip_address="198.51.100.88")
        self.assertIsNone(block.tenant)
        self.assertTrue(block.is_global)
        self.assertIsNotNone(block.expires_at)


class SafeClientIPExtractionTest(TestCase):
    """Task 12: Verify get_client_ip(), throttle consistency, middleware body guard, and pooler config."""

    def setUp(self):
        from django.core.cache import cache

        cache.clear()
        self.client = APIClient()
        self.tenant = Tenant.objects.create(name="IP Org", slug="ip-org")
        self.analyst = User.objects.create_user(
            email="ipanalyst@iporg.test",
            password="ValidPassword123!",
            first_name="Ip",
            last_name="Analyst",
            role=User.Role.ANALYST,
            tenant=self.tenant,
        )
        self.sys_admin = User.objects.create_user(
            email="ipadmin@iporg.test",
            password="ValidPassword123!",
            first_name="Ip",
            last_name="Admin",
            role=User.Role.SYS_ADMIN,
            tenant=self.tenant,
        )

    def test_spoofed_leftmost_xff_ignored_and_malformed_falls_back(self):
        from django.test import RequestFactory, override_settings
        from cybershield_core.ip_utils import get_client_ip

        rf = RequestFactory()
        req = rf.get(
            "/api/auth/login/",
            REMOTE_ADDR="10.20.30.40",
            HTTP_X_FORWARDED_FOR="203.0.113.99, 198.51.100.55",
        )
        with override_settings(TRUSTED_PROXY_COUNT=0):
            self.assertEqual(get_client_ip(req), "10.20.30.40")

        with override_settings(TRUSTED_PROXY_COUNT=1):
            # Spoofed leftmost 203.0.113.99 must NOT be returned; proxy-appended rightmost wins
            self.assertEqual(get_client_ip(req), "198.51.100.55")

        bad_req = rf.get(
            "/api/auth/login/",
            REMOTE_ADDR="10.20.30.40",
            HTTP_X_FORWARDED_FOR="not-an-ip, <script>",
        )
        with override_settings(TRUSTED_PROXY_COUNT=1):
            self.assertEqual(get_client_ip(bad_req), "10.20.30.40")

    def test_rotating_fake_xff_headers_cannot_bypass_bruteforce_or_throttle(self):
        from django.test import override_settings

        fake_headers = [
            "203.0.113.1, 198.51.100.200",
            "203.0.113.2, 198.51.100.200",
            "203.0.113.3, 198.51.100.200",
            "203.0.113.4, 198.51.100.200",
            "203.0.113.5, 198.51.100.200",
        ]
        with override_settings(TRUSTED_PROXY_COUNT=1):
            for xff in fake_headers:
                resp = self.client.post(
                    "/api/auth/login/",
                    {"email": "ipanalyst@iporg.test", "password": "WrongPassword!"},
                    format="json",
                    REMOTE_ADDR="10.0.0.1",
                    HTTP_X_FORWARDED_FOR=xff,
                )
                self.assertEqual(resp.status_code, status.HTTP_401_UNAUTHORIZED)

            # 6th attempt with yet another fake leftmost XFF must be throttled (429)
            throttled = self.client.post(
                "/api/auth/login/",
                {"email": "ipanalyst@iporg.test", "password": "WrongPassword!"},
                format="json",
                REMOTE_ADDR="10.0.0.1",
                HTTP_X_FORWARDED_FOR="203.0.113.99, 198.51.100.200",
            )
            self.assertEqual(throttled.status_code, status.HTTP_429_TOO_MANY_REQUESTS)

        block = IPBlocklist.objects.get(ip_address="198.51.100.200")
        self.assertEqual(block.tenant_id, self.tenant.id)

    def test_login_succeeds_and_passwords_never_logged_by_middleware(self):
        secret_pw = "ValidPassword123!"
        with self.assertLogs("cybershield.audit", level="INFO") as cm:
            resp = self.client.post(
                "/api/auth/login/",
                {"email": "ipanalyst@iporg.test", "password": secret_pw},
                format="json",
                REMOTE_ADDR="198.51.100.210",
            )
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        self.assertIn("access", resp.data)
        self.assertFalse(any(secret_pw in msg for msg in cm.output))

    def test_debug_ip_endpoint_requires_sys_admin_and_reports_headers(self):
        import os
        from unittest.mock import patch

        self.assertEqual(
            self.client.get("/api/auth/debug-ip/").status_code,
            status.HTTP_401_UNAUTHORIZED,
        )
        self.client.force_authenticate(user=self.analyst)
        self.assertEqual(
            self.client.get("/api/auth/debug-ip/").status_code,
            status.HTTP_403_FORBIDDEN,
        )
        self.client.force_authenticate(user=self.sys_admin)
        # Disabled by default (ENABLE_DEBUG_IP != true)
        with patch.dict(os.environ, {"ENABLE_DEBUG_IP": "false"}):
            self.assertEqual(
                self.client.get("/api/auth/debug-ip/").status_code,
                status.HTTP_404_NOT_FOUND,
            )
        with patch.dict(os.environ, {"ENABLE_DEBUG_IP": "true"}):
            resp = self.client.get(
                "/api/auth/debug-ip/",
                REMOTE_ADDR="10.0.0.2",
                HTTP_X_FORWARDED_FOR="203.0.113.50",
                HTTP_X_REAL_IP="203.0.113.50",
            )
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        self.assertEqual(resp.data["remote_addr"], "10.0.0.2")
        self.assertEqual(resp.data["x_forwarded_for"], "203.0.113.50")
        self.assertEqual(resp.data["x_real_ip"], "203.0.113.50")

    def test_pgbouncer_pooler_detection_enables_disable_server_side_cursors(self):
        from cybershield_core.settings import _uses_pgbouncer_pooler

        self.assertTrue(
            _uses_pgbouncer_pooler("postgresql://user:pass@aws-0-ap-south-1.pooler.supabase.com:6543/postgres")
        )
        self.assertFalse(
            _uses_pgbouncer_pooler("postgresql://user:pass@localhost:5432/cybershield_db")
        )


class Week15HonestyAndSimulatedContainmentTest(TestCase):
    """Week 1.5: Verify SIMULATED playbook status and removal of fake SHAP/R2L fallbacks."""

    def setUp(self):
        self.client = APIClient()
        self.tenant = Tenant.objects.create(name="Honest Org", slug="honest-org")
        self.analyst = User.objects.create_user(
            email="honest@honest.org",
            password="ValidPassword123!",
            first_name="Honest",
            last_name="Analyst",
            role=User.Role.ANALYST,
            tenant=self.tenant,
        )
        self.client.force_authenticate(user=self.analyst)

    def test_execute_playbook_marks_fallback_or_echo_as_simulated(self):
        from detection.models import Playbook, PlaybookExecution
        from detection.tasks import execute_playbook

        playbook = Playbook.objects.create(
            tenant=self.tenant,
            name="Sim Containment",
            trigger_mode=Playbook.TriggerMode.MANUAL,
            commands=["echo DROP {ip}"],
        )
        exec_id = execute_playbook(str(playbook.id), target_ip="203.0.113.45", dry_run=False)
        execution = PlaybookExecution.objects.get(id=exec_id)
        self.assertEqual(execution.status, PlaybookExecution.ExecStatus.SIMULATED)
        self.assertNotEqual(execution.status, PlaybookExecution.ExecStatus.SUCCESS)

    def test_explain_endpoint_does_not_fabricate_shap_or_defaults(self):
        alert = Alert.objects.create(
            tenant=self.tenant,
            title="Flowless Alert",
            severity=Alert.Severity.HIGH,
            attack_type=Alert.AttackType.UNSCORED,
            ml_confidence=None,
        )
        resp = self.client.get(f"/api/detection/alerts/{alert.id}/explain/")
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        self.assertFalse(resp.data["shap_available"])
        self.assertEqual(resp.data["explanation"], [])
        self.assertEqual(resp.data["prediction"], "UNSCORED")
        self.assertIsNone(resp.data["confidence"])
        self.assertIsNone(resp.data["dataset_source"])
        self.assertIsNone(resp.data["model_version"])

        list_resp = self.client.get(f"/api/detection/alerts/{alert.id}/")
        self.assertEqual(list_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(list_resp.data["ml_classification"], "UNSCORED")

    def test_incomplete_telemetry_gates_auto_playbook_even_at_high_confidence(self):
        """Even if classifier returns DOS @ 0.99, features_incomplete=True must gate auto-playbooks."""
        from unittest.mock import patch
        from detection.models import Playbook, PlaybookExecution
        from detection.tasks import classify_network_event

        Playbook.objects.create(
            tenant=self.tenant,
            name="Auto Block Critical",
            trigger_mode=Playbook.TriggerMode.AUTO,
            trigger_severity=Alert.Severity.CRITICAL,
            commands=["echo DROP {ip}"],
            is_active=True,
        )
        event = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="203.0.113.250",
            destination_ip="10.0.0.10",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data={
                "proto": "TCP",
                "alert": {"signature": "ET DOS Test", "severity": 1},
                "flow": {"bytes_toserver": 500, "pkts_toserver": 5},
            },
            log_hash="",
            event_source=NetworkEvent.Source.SURICATA,
        )

        classify_network_event(str(event.id))

        alert = Alert.objects.get(network_event=event)
        self.assertTrue(alert.playbook_gated)
        self.assertEqual(alert.attack_type, Alert.AttackType.UNSCORED)
        self.assertEqual(PlaybookExecution.objects.filter(alert=alert).count(), 0)


class Suricata16WiringTest(TestCase):
    """Verify suricata16 manifest loading, 16-feature Suricata scoring, UNSCORED guard, and 7-family gating."""

    def setUp(self):
        self.tenant = Tenant.objects.create(name="Suricata16 Org", slug="suricata16-org")

    def test_suricata16_flow_is_scored_and_benign_creates_no_alert(self):
        from unittest.mock import patch
        from detection.core_ml.inference import classifier
        from detection.tasks import classify_network_event

        classifier.load()
        self.assertEqual(len(classifier.required_feature_columns), 16)

        suricata_flow = {
            "proto": "TCP",
            "flow": {
                "duration": 1.25,
                "pkts_toserver": 10,
                "pkts_toclient": 8,
                "bytes_toserver": 1200,
                "bytes_toclient": 3200,
            },
            "tcp": {"fin": False, "syn": True, "rst": False, "psh": True, "ack": True, "urg": False},
        }
        event = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="198.51.100.55",
            destination_ip="10.0.0.20",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data=suricata_flow,
            log_hash="",
            event_source=NetworkEvent.Source.SURICATA,
        )

        res = classify_network_event(str(event.id))
        event.refresh_from_db()
        self.assertFalse(event.features_incomplete)
        self.assertEqual(event.missing_features, [])
        self.assertIn(
            res["prediction"],
            {"BENIGN", "DOS_DDOS", "PORTSCAN", "BRUTEFORCE", "WEBATTACK", "BOT", "INFILTRATION"},
        )

        # Explicit BENIGN check creates 0 alerts
        benign_ev = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="198.51.100.56",
            destination_ip="10.0.0.20",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data=suricata_flow,
            log_hash="",
            event_source=NetworkEvent.Source.SURICATA,
        )
        with patch.object(classifier, "predict", return_value=("BENIGN", 0.99)):
            benign_res = classify_network_event(str(benign_ev.id))
        self.assertFalse(benign_res["is_threat"])
        self.assertEqual(Alert.objects.filter(network_event=benign_ev).count(), 0)

    def test_missing_suricata16_feature_stays_unscored_without_containment(self):
        from detection.models import MLInferenceLog, Playbook, PlaybookExecution
        from detection.tasks import classify_network_event

        Playbook.objects.create(
            tenant=self.tenant,
            name="Auto Block",
            trigger_mode=Playbook.TriggerMode.AUTO,
            trigger_severity=Alert.Severity.CRITICAL,
            commands=["echo DROP {ip}"],
            is_active=True,
        )
        incomplete_flow = {
            "proto": "TCP",
            "flow": {"duration": 1.0, "pkts_toserver": 5, "bytes_toserver": 500},
        }
        event = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="198.51.100.57",
            destination_ip="10.0.0.20",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data=incomplete_flow,
            log_hash="",
            event_source=NetworkEvent.Source.SURICATA,
        )
        res = classify_network_event(str(event.id))
        event.refresh_from_db()
        self.assertTrue(event.features_incomplete)
        self.assertEqual(event.ml_classification, "UNSCORED")
        self.assertIsNone(event.ml_confidence)
        self.assertEqual(res["prediction"], "UNSCORED")
        self.assertEqual(MLInferenceLog.objects.filter(network_event=event).count(), 0)
        self.assertEqual(PlaybookExecution.objects.count(), 0)

    def test_all_cic7_and_legacy_classes_handled_by_gating_and_rollback(self):
        from django.test import override_settings
        from detection.core_ml.inference import classifier
        from detection.tasks import _confidence_to_severity, _should_gate_playbook

        for benign_cls in ("BENIGN", "NORMAL", "UNSCORED", "UNKNOWN"):
            self.assertTrue(_should_gate_playbook("CRITICAL", 0.99, benign_cls))

        for atk_cls in (
            "DOS_DDOS", "PORTSCAN", "BRUTEFORCE", "WEBATTACK", "BOT", "INFILTRATION",
            "DOS", "PROBE", "R2L", "U2R",
        ):
            sev_high = _confidence_to_severity(atk_cls, 0.90)
            self.assertIn(sev_high, {"HIGH", "CRITICAL", "MEDIUM"})
            self.assertTrue(_should_gate_playbook(sev_high, 0.84, atk_cls))

        self.assertFalse(_should_gate_playbook(_confidence_to_severity("DOS_DDOS", 0.90), 0.90, "DOS_DDOS"))
        self.assertFalse(_should_gate_playbook(_confidence_to_severity("BRUTEFORCE", 0.90), 0.90, "BRUTEFORCE"))
        # Non-allowlisted CIC-7 families must be gated under default AUTO_CONTAIN_CLASSES
        self.assertTrue(_should_gate_playbook(_confidence_to_severity("WEBATTACK", 0.90), 0.90, "WEBATTACK"))
        self.assertTrue(_should_gate_playbook("HIGH", 0.95, "PORTSCAN"))
        # Legacy labels preserve prior HIGH/CRITICAL + >=0.85 behavior
        self.assertFalse(_should_gate_playbook("HIGH", 0.90, "PROBE"))

        with override_settings(MODEL_MANIFEST="cic20_manifest.json"):
            classifier.load()
            self.assertEqual(len(classifier.required_feature_columns), 20)
        classifier.load()
        self.assertEqual(len(classifier.required_feature_columns), 16)

    def test_missing_artifact_and_bad_sha256_fail_loudly_without_fallback(self):
        import json
        from pathlib import Path
        from django.test import override_settings
        from detection.core_ml.inference import MODEL_DIR, ModelArtifactError, classifier
        from detection.tasks import classify_network_event

        self.addCleanup(classifier.load)

        bad_manifest = Path(MODEL_DIR) / "_test_bad_manifest.json"
        missing_model_manifest = {
            "version": "v-test",
            "dataset": "CIC-IDS2017",
            "taxonomy": "cic7",
            "model_file": "_nonexistent_model.pkl",
            "model_sha256": "0" * 64,
            "classes": ["BENIGN", "DOS_DDOS"],
            "features": ["flow_duration"],
        }
        bad_manifest.write_text(json.dumps(missing_model_manifest), encoding="utf-8")
        self.addCleanup(lambda: bad_manifest.unlink(missing_ok=True))

        with override_settings(MODEL_MANIFEST=bad_manifest.name, MODEL_ALLOW_FALLBACK=False):
            with self.assertLogs("cybershield.ml", level="CRITICAL"):
                with self.assertRaises(ModelArtifactError) as ctx:
                    classifier.load()
            self.assertIn("Missing model artifact", str(ctx.exception))
            self.assertFalse(classifier.is_loaded)

            ev = NetworkEvent.objects.create(
                tenant=self.tenant,
                source_ip="198.51.100.70",
                destination_ip="10.0.0.20",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data={"proto": "TCP", "flow": {"duration": 1.0}},
                log_hash="",
                event_source=NetworkEvent.Source.SURICATA,
            )
            res = classify_network_event(str(ev.id))
            ev.refresh_from_db()
            self.assertEqual(res["prediction"], "UNSCORED")
            self.assertEqual(ev.ml_classification, "UNSCORED")
            self.assertIsNone(ev.ml_confidence)

        # Wrong SHA-256 hash raises ModelArtifactError before unpickling
        dummy_pkl = Path(MODEL_DIR) / "_test_dummy_model.pkl"
        dummy_pkl.write_bytes(b"not-a-valid-pickle-if-loaded")
        self.addCleanup(lambda: dummy_pkl.unlink(missing_ok=True))

        wrong_hash_manifest = dict(missing_model_manifest)
        wrong_hash_manifest["model_file"] = dummy_pkl.name
        bad_manifest.write_text(json.dumps(wrong_hash_manifest), encoding="utf-8")

        with override_settings(MODEL_MANIFEST=bad_manifest.name, MODEL_ALLOW_FALLBACK=False):
            with self.assertLogs("cybershield.ml", level="CRITICAL"):
                with self.assertRaises(ModelArtifactError) as ctx2:
                    classifier.load()
            self.assertIn("SHA-256 mismatch", str(ctx2.exception))
            self.assertFalse(classifier.is_loaded)

    def test_auto_contain_classes_allowlist_gates_portscan_and_allows_dos_ddos(self):
        from unittest.mock import patch
        from detection.core_ml.inference import classifier
        from detection.models import Playbook, PlaybookExecution
        from detection.tasks import classify_network_event

        classifier.load()
        Playbook.objects.create(
            tenant=self.tenant,
            name="Auto Block HIGH",
            trigger_mode=Playbook.TriggerMode.AUTO,
            trigger_severity=Alert.Severity.HIGH,
            commands=["echo DROP {ip}"],
            is_active=True,
        )
        suricata_flow = {
            "proto": "TCP",
            "flow": {
                "duration": 1.25,
                "pkts_toserver": 10,
                "pkts_toclient": 8,
                "bytes_toserver": 1200,
                "bytes_toclient": 3200,
            },
            "tcp": {"fin": False, "syn": True, "rst": False, "psh": True, "ack": True, "urg": False},
        }

        ev_scan = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="198.51.100.81",
            destination_ip="10.0.0.20",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data=suricata_flow,
            log_hash="",
            event_source=NetworkEvent.Source.SURICATA,
        )
        with patch.object(classifier, "predict", return_value=("PORTSCAN", 0.95)):
            classify_network_event(str(ev_scan.id))
        alert_scan = Alert.objects.get(network_event=ev_scan)
        self.assertEqual(alert_scan.severity, Alert.Severity.HIGH)
        self.assertTrue(alert_scan.playbook_gated)
        self.assertEqual(PlaybookExecution.objects.filter(alert=alert_scan).count(), 0)

        ev_dos = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="198.51.100.82",
            destination_ip="10.0.0.20",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data=suricata_flow,
            log_hash="",
            event_source=NetworkEvent.Source.SURICATA,
        )
        with patch.object(classifier, "predict", return_value=("DOS_DDOS", 0.90)):
            classify_network_event(str(ev_dos.id))
        alert_dos = Alert.objects.get(network_event=ev_dos)
        self.assertEqual(alert_dos.severity, Alert.Severity.HIGH)
        self.assertFalse(alert_dos.playbook_gated)
        self.assertEqual(PlaybookExecution.objects.filter(alert=alert_dos).count(), 1)

    def test_health_endpoint_reports_model_status_and_hash_ok(self):
        import json
        from pathlib import Path
        from django.test import Client, override_settings
        from rest_framework.test import APIClient
        from detection.core_ml.inference import MODEL_DIR, classifier

        self.addCleanup(classifier.load)
        pub_client = Client()
        pub_resp = pub_client.get("/api/health/")
        self.assertEqual(pub_resp.status_code, 200)
        self.assertEqual(set(pub_resp.json().keys()), {"status"})
        self.assertIn(pub_resp.json()["status"], ("ok", "degraded"))

        tenant = Tenant.objects.create(name="Health Org", slug="health-org")
        sys_admin = User.objects.create_user(
            email="health_adm@test.local",
            password="StrongPassword!123",
            first_name="Health",
            last_name="Admin",
            role=User.Role.SYS_ADMIN,
            tenant=tenant,
        )
        api_client = APIClient()
        api_client.force_authenticate(user=sys_admin)

        resp = api_client.get("/api/health/detail/")
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()
        self.assertIn("model", payload)
        self.assertTrue(payload["model"]["loaded"])
        self.assertEqual(payload["model"]["manifest"], "suricata16_manifest.json")
        self.assertEqual(payload["model"]["version"], "v3.0-suricata16")
        self.assertTrue(payload["model"]["hash_ok"])

        bad_manifest = Path(MODEL_DIR) / "_test_health_bad_manifest.json"
        bad_manifest.write_text(
            json.dumps({
                "version": "v-broken",
                "model_file": "_missing_health_model.pkl",
                "model_sha256": "0" * 64,
                "classes": ["BENIGN"],
                "features": ["flow_duration"],
            }),
            encoding="utf-8",
        )
        self.addCleanup(lambda: bad_manifest.unlink(missing_ok=True))

        with override_settings(MODEL_MANIFEST=bad_manifest.name, MODEL_ALLOW_FALLBACK=False):
            classifier._reset_loaded_state()
            bad_pub = pub_client.get("/api/health/")
            self.assertEqual(bad_pub.status_code, 200)
            self.assertEqual(bad_pub.json(), {"status": "degraded"})

            bad_resp = api_client.get("/api/health/detail/")
            self.assertEqual(bad_resp.status_code, 200)
            bad_model = bad_resp.json()["model"]
            self.assertFalse(bad_model["loaded"])
            self.assertFalse(bad_model["hash_ok"])

    def test_shap_handles_list_and_3d_array_and_real_model(self):
        import numpy as np
        from unittest.mock import MagicMock, patch
        from detection.core_ml.inference import classifier

        classifier.load()
        sample = {
            col: float(idx + 1)
            for idx, col in enumerate(classifier.required_feature_columns)
        }
        n_feat = len(classifier.required_feature_columns)
        fake_proba = np.array([[0.05, 0.90, 0.01, 0.01, 0.01, 0.01, 0.01]])

        # Format 1: legacy list of per-class (1, n_features) arrays -> class_idx=1
        list_sv = [np.zeros((1, n_feat)) for _ in range(7)]
        list_sv[1][0, 3] = 0.77
        mock_exp_list = MagicMock()
        mock_exp_list.shap_values.return_value = list_sv

        orig_exp = classifier._explainer
        try:
            classifier._explainer = mock_exp_list
            with patch.object(classifier._model, "predict_proba", return_value=fake_proba):
                out_list = classifier.explain(sample, top_n=5)
            self.assertEqual(len(out_list), 5)
            self.assertEqual(out_list[0]["feature"], classifier.required_feature_columns[3])
            self.assertAlmostEqual(out_list[0]["shap_value"], 0.77, places=4)
            self.assertEqual(out_list[0]["direction"], "increases_risk")

            # Format 2: modern 3D array (1, n_features, n_classes) -> class_idx=1
            arr3d = np.zeros((1, n_feat, 7))
            arr3d[0, 5, 1] = -0.66
            mock_exp_3d = MagicMock()
            mock_exp_3d.shap_values.return_value = arr3d
            classifier._explainer = mock_exp_3d
            with patch.object(classifier._model, "predict_proba", return_value=fake_proba):
                out_3d = classifier.explain(sample, top_n=5)
            self.assertEqual(len(out_3d), 5)
            self.assertEqual(out_3d[0]["feature"], classifier.required_feature_columns[5])
            self.assertAlmostEqual(out_3d[0]["shap_value"], -0.66, places=4)
            self.assertEqual(out_3d[0]["direction"], "decreases_risk")
        finally:
            classifier._explainer = orig_exp

        # Real suricata16 model + installed shap package
        real_out = classifier.explain(sample, top_n=6)
        self.assertEqual(len(real_out), 6)
        self.assertIn(real_out[0]["direction"], {"increases_risk", "decreases_risk"})
        self.assertIsInstance(real_out[0]["shap_value"], float)

    def test_on_demand_shap_not_eager_and_cached_on_explain(self):
        from unittest.mock import patch
        from django.contrib.auth import get_user_model
        from rest_framework.test import APIClient
        from detection.core_ml.inference import classifier
        from detection.models import MLInferenceLog
        from detection.tasks import classify_network_event, ensure_shap_explanation

        classifier.load()
        User = get_user_model()
        analyst = User.objects.create_user(
            email="shap_analyst@test.local",
            password="StrongPass!123",
            first_name="Shap",
            last_name="Analyst",
            role="ANALYST",
            tenant=self.tenant,
        )
        suricata_flow = {
            "proto": "TCP",
            "flow": {
                "duration": 1.25,
                "pkts_toserver": 10,
                "pkts_toclient": 8,
                "bytes_toserver": 1200,
                "bytes_toclient": 3200,
            },
            "tcp": {"fin": False, "syn": True, "rst": False, "psh": True, "ack": True, "urg": False},
        }
        event = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="198.51.100.99",
            destination_ip="10.0.0.20",
            protocol=NetworkEvent.Protocol.TCP,
            raw_data=suricata_flow,
            log_hash="",
            event_source=NetworkEvent.Source.SURICATA,
        )
        with patch.object(classifier, "predict", return_value=("DOS_DDOS", 0.92)):
            classify_network_event(str(event.id))

        log = MLInferenceLog.objects.get(network_event=event)
        self.assertFalse(log.shap_explanation)  # Not computed eagerly during classification
        alert = Alert.objects.get(network_event=event)

        api = APIClient()
        api.force_authenticate(user=analyst)
        r1 = api.get(f"/api/detection/alerts/{alert.id}/explain/")
        self.assertEqual(r1.status_code, 200)
        self.assertTrue(r1.data["shap_available"])
        self.assertEqual(len(r1.data["explanation"]), 8)

        log.refresh_from_db()
        self.assertEqual(len(log.shap_explanation), 8)

        # Second request returns saved explanation without calling classifier.explain()
        with patch.object(classifier, "explain", side_effect=AssertionError("should not recompute")):
            r2 = api.get(f"/api/detection/alerts/{alert.id}/explain/")
            self.assertEqual(r2.status_code, 200)
            self.assertEqual(r2.data["explanation"], r1.data["explanation"])
            self.assertEqual(ensure_shap_explanation(log), r1.data["explanation"])

    def test_app_starts_when_shap_warmup_off_and_supports_warmup_opt_in(self):
        import os
        from unittest.mock import patch
        from django.test import Client
        from cybershield_core.asgi import application
        from detection.core_ml.inference import classifier

        self.assertIsNotNone(application)
        orig_exp = classifier._explainer
        try:
            classifier._explainer = None
            with patch.dict(os.environ, {"SHAP_WARMUP": "false"}):
                self.assertFalse(classifier.maybe_start_shap_warmup())
                self.assertIsNone(classifier._explainer)

            resp = Client().get("/api/health/")
            self.assertEqual(resp.status_code, 200)

            with patch.dict(os.environ, {"SHAP_WARMUP": "true"}):
                with patch("detection.core_ml.inference.threading.Thread") as mock_thread:
                    self.assertTrue(classifier.maybe_start_shap_warmup())
                    mock_thread.return_value.start.assert_called_once()
        finally:
            classifier._explainer = orig_exp


class ContainmentGuardsTask0Test(TestCase):
    """Task 0: Verify is_blockable_ip refusals, REJECTED status, expires_at TTL, and active-block cap."""

    def setUp(self):
        self.tenant = Tenant.objects.create(name="Guard Org", slug="guard-org")
        self.other_tenant = Tenant.objects.create(name="Other Guard Org", slug="other-guard-org")

    def test_is_blockable_ip_refuses_all_unsafe_ranges_allowlist_and_platform_ip(self):
        from django.test import override_settings
        from detection.containment import is_blockable_ip
        from detection.models import IPAllowlist

        refused_cases = [
            "not-an-ip",
            "",
            "10.1.2.3",
            "172.16.5.4",
            "192.168.1.10",
            "::ffff:192.168.1.10",
            "fd00::1",
            "127.0.0.1",
            "::1",
            "169.254.10.20",
            "fe80::1",
            "224.0.0.1",
            "ff02::1",
            "240.0.0.1",
            "0.0.0.0",
        ]
        for bad_ip in refused_cases:
            ok, reason = is_blockable_ip(self.tenant, bad_ip)
            self.assertFalse(ok, f"Expected refusal for {bad_ip}")
            self.assertTrue(reason)

        # Public external IP allowed
        self.assertTrue(is_blockable_ip(self.tenant, "198.51.100.44")[0])
        self.assertTrue(is_blockable_ip(self.tenant, "2606:4700:4700::1111")[0])

        # Per-tenant allowlist (exact & CIDR)
        IPAllowlist.objects.create(tenant=self.tenant, ip_or_cidr="198.51.100.44", reason="Partner")
        IPAllowlist.objects.create(tenant=self.tenant, ip_or_cidr="203.0.113.0/24", reason="Office")
        self.assertFalse(is_blockable_ip(self.tenant, "198.51.100.44")[0])
        self.assertFalse(is_blockable_ip(self.tenant, "203.0.113.88")[0])
        # Other tenant is unaffected by tenant-scoped allowlist
        self.assertTrue(is_blockable_ip(self.other_tenant, "198.51.100.44")[0])

        # Platform's own IP refused
        with override_settings(PLATFORM_OWN_IPS=["198.51.100.250"]):
            ok, reason = is_blockable_ip(self.tenant, "198.51.100.250")
            self.assertFalse(ok)
            self.assertIn("platform", reason.lower())

    def test_execute_playbook_rejects_unsafe_ips_sets_ttl_and_enforces_cap(self):
        from datetime import timedelta
        from django.test import override_settings
        from django.utils import timezone
        from detection.models import IPBlocklist, Playbook, PlaybookExecution
        from detection.tasks import execute_playbook

        pb = Playbook.objects.create(
            tenant=self.tenant,
            name="Guard PB",
            trigger_mode=Playbook.TriggerMode.MANUAL,
            commands=["echo DROP {ip}"],
        )

        # Refused RFC1918 IP -> REJECTED with logged reason, no block created
        with self.assertLogs("cybershield.detection.tasks", level="WARNING"):
            eid = execute_playbook(str(pb.id), target_ip="192.168.1.50", dry_run=False)
        ex = PlaybookExecution.objects.get(id=eid)
        self.assertEqual(ex.status, PlaybookExecution.ExecStatus.REJECTED)
        self.assertIn("RFC1918", ex.stderr)
        self.assertFalse(IPBlocklist.objects.filter(tenant=self.tenant, ip_address="192.168.1.50").exists())

        # Valid external IP -> SIMULATED + expires_at clamped to max 1440 min
        with override_settings(AUTO_BLOCK_TTL_MINUTES=5000):
            eid_ok = execute_playbook(str(pb.id), target_ip="198.51.100.10", dry_run=False)
        ex_ok = PlaybookExecution.objects.get(id=eid_ok)
        self.assertEqual(ex_ok.status, PlaybookExecution.ExecStatus.SIMULATED)
        blk = IPBlocklist.objects.get(tenant=self.tenant, ip_address="198.51.100.10")
        self.assertIsNotNone(blk.expires_at)
        self.assertLessEqual(blk.expires_at, timezone.now() + timedelta(minutes=1441))

        # Per-tenant active block cap=1 -> second distinct IP is REJECTED
        with override_settings(AUTO_BLOCK_MAX_ACTIVE=1):
            eid_cap = execute_playbook(str(pb.id), target_ip="198.51.100.11", dry_run=False)
        ex_cap = PlaybookExecution.objects.get(id=eid_cap)
        self.assertEqual(ex_cap.status, PlaybookExecution.ExecStatus.REJECTED)
        self.assertIn("cap", ex_cap.stderr.lower())


class AgentDispatchTask1Test(TestCase):
    """Task 1: Dispatch QUEUED BlockCommand when online agent exists (<5m), else keep SIMULATED."""

    def setUp(self):
        self.tenant = Tenant.objects.create(name="Dispatch Org", slug="dispatch-org")

    def test_online_agent_queues_block_command_while_stale_agent_falls_back_to_simulated(self):
        from datetime import timedelta
        from django.utils import timezone
        from detection.models import BlockCommand, EnforcementAgent, Playbook, PlaybookExecution
        from detection.tasks import execute_playbook

        pb = Playbook.objects.create(
            tenant=self.tenant,
            name="Agent Dispatch PB",
            trigger_mode=Playbook.TriggerMode.MANUAL,
            commands=["echo DROP {ip}"],
        )

        # Stale agent (6 minutes ago) -> fallback to SIMULATED, no BlockCommand
        agent = EnforcementAgent.objects.create(
            tenant=self.tenant,
            name="gw-1",
            api_key_hash=EnforcementAgent.hash_key("dummy-secret-for-test"),
            last_seen=timezone.now() - timedelta(minutes=6),
            is_active=True,
        )
        eid_sim = execute_playbook(str(pb.id), target_ip="198.51.100.31", dry_run=False)
        self.assertEqual(PlaybookExecution.objects.get(id=eid_sim).status, PlaybookExecution.ExecStatus.SIMULATED)
        self.assertEqual(BlockCommand.objects.filter(tenant=self.tenant).count(), 0)

        # Online agent (1 minute ago) -> QUEUED BlockCommand + PENDING execution
        agent.last_seen = timezone.now() - timedelta(minutes=1)
        agent.save(update_fields=["last_seen"])

        eid_q = execute_playbook(str(pb.id), target_ip="198.51.100.32", dry_run=False)
        ex_q = PlaybookExecution.objects.get(id=eid_q)
        self.assertEqual(ex_q.status, PlaybookExecution.ExecStatus.PENDING)
        cmd = BlockCommand.objects.get(tenant=self.tenant, ip="198.51.100.32")
        self.assertEqual(cmd.status, BlockCommand.Status.QUEUED)
        self.assertEqual(cmd.agent, agent)
        self.assertEqual(cmd.playbook_execution, ex_q)
        self.assertIsNotNone(cmd.expires_at)


class AgentPullApiTask2Test(TestCase):
    """Task 2: Pull-model API auth, tenant isolation, throttling, idempotency, and management command."""

    def setUp(self):
        from datetime import timedelta
        from django.utils import timezone
        from rest_framework.test import APIClient
        from detection.models import EnforcementAgent

        self.client = APIClient()
        self.tenant_a = Tenant.objects.create(name="Agent Org A", slug="agent-org-a")
        self.tenant_b = Tenant.objects.create(name="Agent Org B", slug="agent-org-b")
        self.analyst_a = User.objects.create_user(
            email="agent_analyst_a@test.local",
            password="StrongPassword!123",
            first_name="A",
            last_name="Analyst",
            role=User.Role.ANALYST,
            tenant=self.tenant_a,
        )
        self.raw_key_a = "test-agent-key-alpha-12345"
        self.raw_key_b = "test-agent-key-beta-67890"
        self.agent_a = EnforcementAgent.objects.create(
            tenant=self.tenant_a,
            name="gw-a",
            api_key_hash=EnforcementAgent.hash_key(self.raw_key_a),
            last_seen=timezone.now() - timedelta(minutes=1),
            is_active=True,
        )
        self.agent_b = EnforcementAgent.objects.create(
            tenant=self.tenant_b,
            name="gw-b",
            api_key_hash=EnforcementAgent.hash_key(self.raw_key_b),
            last_seen=timezone.now() - timedelta(minutes=1),
            is_active=True,
        )

    def test_agent_auth_isolation_idempotency_and_containment_log_sync(self):
        from detection.models import BlockCommand, IPBlocklist, Playbook, PlaybookExecution
        from detection.tasks import execute_playbook

        # Unauthenticated or bad key rejected (401); JWT analyst rejected (401/403)
        self.assertIn(self.client.get("/api/agent/commands/pending/").status_code, (401, 403))
        self.assertIn(
            self.client.get("/api/agent/commands/pending/", HTTP_X_AGENT_KEY="wrong-key").status_code,
            (401, 403),
        )
        self.client.force_authenticate(user=self.analyst_a)
        self.assertIn(self.client.get("/api/agent/commands/pending/").status_code, (401, 403))
        self.client.force_authenticate(user=None)

        # Disabled agent key rejected
        self.agent_b.is_active = False
        self.agent_b.save(update_fields=["is_active"])
        self.assertIn(
            self.client.get("/api/agent/commands/pending/", HTTP_X_AGENT_KEY=self.raw_key_b).status_code,
            (401, 403),
        )
        self.agent_b.is_active = True
        self.agent_b.save(update_fields=["is_active"])

        # Dispatch BlockCommand for tenant A
        pb = Playbook.objects.create(
            tenant=self.tenant_a,
            name="Pull API PB",
            trigger_mode=Playbook.TriggerMode.MANUAL,
            commands=["echo DROP {ip}"],
        )
        eid = execute_playbook(str(pb.id), target_ip="198.51.100.60", dry_run=False)
        cmd = BlockCommand.objects.get(tenant=self.tenant_a, ip="198.51.100.60")

        # Tenant B cannot see or update Tenant A's command
        r_b_list = self.client.get("/api/agent/commands/pending/", HTTP_X_AGENT_KEY=self.raw_key_b)
        self.assertEqual(r_b_list.status_code, 200)
        self.assertEqual(r_b_list.data["commands"], [])
        r_b_post = self.client.post(
            f"/api/agent/commands/{cmd.id}/result/",
            {"status": "APPLIED", "result_message": "hijack"},
            format="json",
            HTTP_X_AGENT_KEY=self.raw_key_b,
        )
        self.assertEqual(r_b_post.status_code, 404)

        # Tenant A receives pending command, posts APPLIED, second APPLIED is idempotent
        r_a_list = self.client.get("/api/agent/commands/pending/", HTTP_X_AGENT_KEY=self.raw_key_a)
        self.assertEqual(r_a_list.status_code, 200)
        self.assertEqual(len(r_a_list.data["commands"]), 1)
        self.assertEqual(r_a_list.data["commands"][0]["id"], str(cmd.id))

        r_apply_1 = self.client.post(
            f"/api/agent/commands/{cmd.id}/result/",
            {"status": "APPLIED", "result_message": "iptables rule added"},
            format="json",
            HTTP_X_AGENT_KEY=self.raw_key_a,
        )
        self.assertEqual(r_apply_1.status_code, 200)
        self.assertFalse(r_apply_1.data["idempotent"])

        ex = PlaybookExecution.objects.get(id=eid)
        self.assertEqual(ex.status, PlaybookExecution.ExecStatus.SUCCESS)
        self.assertIn("iptables rule added", ex.stdout)
        stdout_len = len(ex.stdout)

        r_apply_2 = self.client.post(
            f"/api/agent/commands/{cmd.id}/result/",
            {"status": "APPLIED", "result_message": "duplicate delivery"},
            format="json",
            HTTP_X_AGENT_KEY=self.raw_key_a,
        )
        self.assertEqual(r_apply_2.status_code, 200)
        self.assertTrue(r_apply_2.data["idempotent"])
        ex.refresh_from_db()
        self.assertEqual(len(ex.stdout), stdout_len)

        # APPLIED -> EXPIRED cleanup unblocks IPBlocklist row
        r_exp = self.client.post(
            f"/api/agent/commands/{cmd.id}/result/",
            {"status": "EXPIRED", "result_message": "ttl expired, rule removed"},
            format="json",
            HTTP_X_AGENT_KEY=self.raw_key_a,
        )
        self.assertEqual(r_exp.status_code, 200)
        self.assertFalse(r_exp.data["idempotent"])
        self.assertFalse(IPBlocklist.objects.get(tenant=self.tenant_a, ip_address="198.51.100.60").is_active)

    def test_create_enforcement_agent_management_command_hashes_key(self):
        from io import StringIO
        from django.core.management import call_command
        from detection.models import EnforcementAgent

        out = StringIO()
        call_command(
            "create_enforcement_agent",
            "--tenant", self.tenant_a.slug,
            "--name", "edge-fw-02",
            stdout=out,
        )
        text = out.getvalue()
        self.assertIn("CYBERSHIELD_AGENT_KEY=", text)
        raw_key = text.split("CYBERSHIELD_AGENT_KEY=")[1].strip().splitlines()[0]
        agent = EnforcementAgent.objects.get(tenant=self.tenant_a, name="edge-fw-02")
        self.assertEqual(agent.api_key_hash, EnforcementAgent.hash_key(raw_key))
        self.assertNotEqual(agent.api_key_hash, raw_key)

    def test_expired_queued_command_skipped_on_poll_failed_sync_and_throttling(self):
        from datetime import timedelta
        from unittest.mock import patch
        from django.utils import timezone
        from detection.agent_api import AgentPollThrottle
        from detection.models import BlockCommand, IPBlocklist, Playbook, PlaybookExecution
        from detection.tasks import execute_playbook

        # Expired QUEUED command is transitioned to EXPIRED on poll
        expired_cmd = BlockCommand.objects.create(
            tenant=self.tenant_a,
            agent=self.agent_a,
            ip="198.51.100.71",
            reason="Old block",
            expires_at=timezone.now() - timedelta(minutes=2),
            status=BlockCommand.Status.QUEUED,
        )
        r_poll = self.client.get("/api/agent/commands/pending/", HTTP_X_AGENT_KEY=self.raw_key_a)
        self.assertEqual(r_poll.status_code, 200)
        self.assertEqual(r_poll.data["commands"], [])
        expired_cmd.refresh_from_db()
        self.assertEqual(expired_cmd.status, BlockCommand.Status.EXPIRED)

        # FAILED result marks PlaybookExecution=FAILED and deactivates IPBlocklist
        pb = Playbook.objects.create(
            tenant=self.tenant_a,
            name="Fail Sync PB",
            trigger_mode=Playbook.TriggerMode.MANUAL,
            commands=["echo DROP {ip}"],
        )
        eid = execute_playbook(str(pb.id), target_ip="198.51.100.72", dry_run=False)
        cmd_fail = BlockCommand.objects.get(tenant=self.tenant_a, ip="198.51.100.72")
        r_fail = self.client.post(
            f"/api/agent/commands/{cmd_fail.id}/result/",
            {"status": "FAILED", "result_message": "iptables permission denied"},
            format="json",
            HTTP_X_AGENT_KEY=self.raw_key_a,
        )
        self.assertEqual(r_fail.status_code, 200)
        self.assertEqual(
            PlaybookExecution.objects.get(id=eid).status,
            PlaybookExecution.ExecStatus.FAILED,
        )
        self.assertFalse(IPBlocklist.objects.get(tenant=self.tenant_a, ip_address="198.51.100.72").is_active)

        # Throttling active on agent endpoint (2/minute test override)
        with patch.object(AgentPollThrottle, "get_rate", return_value="2/minute"):
            self.assertEqual(
                self.client.get("/api/agent/commands/pending/", HTTP_X_AGENT_KEY=self.raw_key_b).status_code,
                200,
            )
            self.assertEqual(
                self.client.get("/api/agent/commands/pending/", HTTP_X_AGENT_KEY=self.raw_key_b).status_code,
                200,
            )
            self.assertEqual(
                self.client.get("/api/agent/commands/pending/", HTTP_X_AGENT_KEY=self.raw_key_b).status_code,
                429,
            )


class Stage2RuntimeTask3Test(TestCase):
    """Task 3: Train-serve skew, policy routing, Redis-down LRU, hash verification, and no buffering of incomplete flows."""

    def test_train_serve_skew_exact_match_with_seq_data(self):
        import sys
        from pathlib import Path
        import numpy as np
        import pandas as pd
        from detection.core_ml.stage2 import HostWindowBuffer, Stage2Runtime, build_window_and_mask

        repo_root = Path(__file__).resolve().parents[2]
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        from ml_pipeline.seq_data import LazyHostSequenceDataset, build_lazy_host_window_indices

        rt = Stage2Runtime(window_buffer=HostWindowBuffer(redis_url="")).load()
        rng = np.random.default_rng(123)
        n_flows = 16
        # Interleave 13 flows for Host A (crosses W=10 wraparound) and 3 flows for Host B
        hosts = ["198.51.100.55"] * 5 + ["198.51.100.56"] * 3 + ["198.51.100.55"] * 8
        raw_mat = rng.uniform(0.0, 500.0, size=(n_flows, len(rt.feature_order))).astype(np.float32)

        scaled_mat = ((raw_mat.astype(np.float64) - rt._mean_f64) / rt._std_f64).astype(np.float32)
        df = pd.DataFrame({
            "Source IP": hosts,
            "_block_key": ["day::0"] * n_flows,
            "label_int": np.zeros(n_flows, dtype=np.int64),
        })
        win_idx, labels = build_lazy_host_window_indices(df, window_size=rt.window_size)
        ds = LazyHostSequenceDataset(scaled_mat, win_idx, labels)

        tenant_id = "tenant-skew-1"
        for i in range(n_flows):
            fdict = {col: float(raw_mat[i, j]) for j, col in enumerate(rt.feature_order)}
            live_scaled = rt._extract_and_scale(fdict)
            self.assertIsNotNone(live_scaled)
            prior = rt.buffer.get_history(tenant_id, hosts[i])
            live_win, live_mask = build_window_and_mask(
                prior, live_scaled, window_size=rt.window_size, n_features=len(rt.feature_order)
            )
            rt.buffer.append(tenant_id, hosts[i], live_scaled)

            seq_win, seq_mask, _ = ds[i]
            np.testing.assert_allclose(live_win[0], seq_win.numpy(), rtol=0.0, atol=1e-6)
            np.testing.assert_array_equal(live_mask[0], seq_mask.numpy())

    def test_policy_routing_rf_only_policy1_policy2_and_real_onnx(self):
        from unittest.mock import patch
        import numpy as np
        from detection.core_ml.stage2 import HostWindowBuffer, Stage2Runtime

        rt = Stage2Runtime(window_buffer=HostWindowBuffer(redis_url="")).load()
        sample = {col: float(i + 1) for i, col in enumerate(rt.feature_order)}

        def probs_for(label: str, conf: float) -> list[float]:
            idx = rt.class_order.index(label)
            rem = (1.0 - conf) / (len(rt.class_order) - 1)
            arr = [rem] * len(rt.class_order)
            arr[idx] = conf
            return arr

        fake_cnn = np.array(probs_for("WEBATTACK", 0.91), dtype=np.float32)

        with patch.object(rt, "_run_cnn", return_value=fake_cnn) as mock_cnn:
            # rf_only never calls CNN even at low confidence on WEBATTACK
            r_rf = rt.score("t1", "198.51.100.1", sample, probs_for("WEBATTACK", 0.55), policy="rf_only")
            self.assertEqual(r_rf["route"], "rf")
            self.assertEqual(r_rf["label"], "WEBATTACK")
            mock_cnn.assert_not_called()

            # policy1 accepts BENIGN >= 0.9, rejects DOS_DDOS < 0.9 and PORTSCAN >= 0.98
            r_p1_ok = rt.score("t1", "198.51.100.1", sample, probs_for("BENIGN", 0.92), policy="policy1")
            self.assertEqual(r_p1_ok["route"], "rf")
            mock_cnn.assert_not_called()

            r_p1_low = rt.score("t1", "198.51.100.1", sample, probs_for("DOS_DDOS", 0.85), policy="policy1")
            self.assertEqual(r_p1_low["route"], "cnn")
            self.assertEqual(r_p1_low["label"], "WEBATTACK")

            r_p1_ps = rt.score("t1", "198.51.100.1", sample, probs_for("PORTSCAN", 0.98), policy="policy1")
            self.assertEqual(r_p1_ps["route"], "cnn")

            # policy2 accepts PORTSCAN >= 0.9 (in R) and defers WEBATTACK >= 0.98 (not in R)
            mock_cnn.reset_mock()
            r_p2_ps = rt.score("t1", "198.51.100.1", sample, probs_for("PORTSCAN", 0.95), policy="policy2")
            self.assertEqual(r_p2_ps["route"], "rf")
            self.assertEqual(r_p2_ps["label"], "PORTSCAN")
            mock_cnn.assert_not_called()

            r_p2_web = rt.score("t1", "198.51.100.1", sample, probs_for("WEBATTACK", 0.98), policy="policy2")
            self.assertEqual(r_p2_web["route"], "cnn")

        # Real ONNX forward pass (unmocked) on deferred flow
        r_real = rt.score("t1", "198.51.100.2", sample, probs_for("PORTSCAN", 0.95), policy="policy1")
        self.assertEqual(r_real["route"], "cnn")
        self.assertIn(r_real["label"], rt.class_order)
        self.assertGreater(r_real["confidence"], 0.0)

    def test_redis_down_lru_fallback_hash_mismatch_and_incomplete_not_buffered(self):
        import json
        import shutil
        from pathlib import Path
        from unittest.mock import MagicMock
        from detection.core_ml.inference import MODEL_DIR, ModelArtifactError
        from detection.core_ml.stage2 import HostWindowBuffer, Stage2Runtime

        # 1. Redis failure -> silent fallback to bounded LRU (never raises)
        broken_redis = MagicMock()
        broken_redis.get.side_effect = ConnectionError("redis down")
        broken_redis.setex.side_effect = ConnectionError("redis down")
        buf = HostWindowBuffer(max_history=3, ttl_seconds=600, max_hosts_lru=2, redis_client=broken_redis)

        buf.append("t1", "198.51.100.1", [1.0] * 16)
        buf.append("t1", "198.51.100.1", [2.0] * 16)
        buf.append("t1", "198.51.100.2", [3.0] * 16)
        # Touch host .1 via LRU so host .2 becomes oldest and gets evicted when host .3 arrives
        self.assertEqual(len(buf.get_history("t1", "198.51.100.1")), 2)
        buf.append("t1", "198.51.100.3", [4.0] * 16)
        self.assertEqual(buf.get_history("t1", "198.51.100.2"), [])
        self.assertEqual(len(buf.get_history("t1", "198.51.100.1")), 2)

        # 2. Hash mismatch raises ModelArtifactError (no silent fallback)
        bad_manifest = Path(MODEL_DIR) / "_test_stage2_bad_manifest.json"
        orig_manifest = json.loads((Path(MODEL_DIR) / "cnn_bilstm_onnx_manifest.json").read_text(encoding="utf-8"))
        orig_manifest["onnx_sha256"] = "0" * 64
        bad_manifest.write_text(json.dumps(orig_manifest), encoding="utf-8")
        self.addCleanup(lambda: bad_manifest.unlink(missing_ok=True))

        with self.assertRaises(ModelArtifactError) as ctx:
            Stage2Runtime(manifest_path=bad_manifest.name).load()
        self.assertIn("SHA-256 mismatch", str(ctx.exception))

        # 3. Incomplete or NaN features are never buffered
        rt = Stage2Runtime(window_buffer=HostWindowBuffer(redis_url="")).load()
        incomplete = {col: 1.0 for col in rt.feature_order[:-2]}
        nan_dict = {col: 1.0 for col in rt.feature_order}
        nan_dict[rt.feature_order[0]] = float("nan")
        rf_p = [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]

        res_inc = rt.score("t_inc", "198.51.100.88", incomplete, rf_p, policy="policy1")
        res_nan = rt.score("t_inc", "198.51.100.88", nan_dict, rf_p, policy="policy1")
        self.assertEqual(res_inc["label"], "UNSCORED")
        self.assertTrue(res_inc["features_incomplete"])
        self.assertIsNone(res_inc["confidence"])
        self.assertEqual(res_nan["label"], "UNSCORED")
        self.assertEqual(rt.buffer.get_history("t_inc", "198.51.100.88"), [])
        _ = shutil  # keep explicit import clean if unused


class Stage2WiringTask3Test(TestCase):
    """Task 2 & 3: STAGE2_MODE off/shadow/active wiring, error fallback, UNSCORED skip, and /api/health/."""

    def setUp(self):
        from detection.core_ml.inference import classifier
        from detection.models import Playbook

        self.tenant = Tenant.objects.create(name="Wire Org", slug="wire-org")
        classifier.load()
        self.playbook = Playbook.objects.create(
            tenant=self.tenant,
            name="Wire Auto Block",
            trigger_mode=Playbook.TriggerMode.AUTO,
            trigger_severity=Alert.Severity.HIGH,
            commands=["echo DROP {ip}"],
            is_active=True,
        )
        self.complete_flow = {
            "proto": "TCP",
            "flow": {
                "duration": 1.25,
                "pkts_toserver": 10,
                "pkts_toclient": 8,
                "bytes_toserver": 1200,
                "bytes_toclient": 3200,
            },
            "tcp": {"fin": False, "syn": True, "rst": False, "psh": True, "ack": True, "urg": False},
        }

    def test_stage2_off_shadow_active_and_health(self):
        import os
        from unittest.mock import patch
        import numpy as np
        from django.test import Client
        from detection.core_ml.inference import classifier
        from detection.core_ml.stage2 import HostWindowBuffer, stage2_runtime
        from detection.models import MLInferenceLog, PlaybookExecution
        from detection.tasks import classify_network_event

        stage2_runtime._buffer = HostWindowBuffer(redis_url="")
        stage2_runtime.load()

        # 1. OFF mode -> Stage2 skipped, stage2=None, /api/health/ reports off & hash_ok=True
        with patch.dict(os.environ, {"STAGE2_MODE": "off", "STAGE2_POLICY": "policy1"}):
            ev_off = NetworkEvent.objects.create(
                tenant=self.tenant,
                source_ip="198.51.100.10",
                destination_ip="10.0.0.20",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data=self.complete_flow,
                log_hash="",
                event_source=NetworkEvent.Source.SURICATA,
            )
            with patch.object(classifier, "predict", return_value=("DOS_DDOS", 0.90)):
                with patch.object(stage2_runtime, "score") as m_sc, patch.object(stage2_runtime, "score_shadow") as m_sh:
                    classify_network_event(str(ev_off.id))
                    m_sc.assert_not_called()
                    m_sh.assert_not_called()
            self.assertIsNone(MLInferenceLog.objects.get(network_event=ev_off).stage2)

            admin_user = User.objects.create_user(
                email="s2_health_admin@test.local",
                password="StrongPassword!123",
                first_name="S2",
                last_name="Admin",
                role=User.Role.SYS_ADMIN,
                tenant=self.tenant,
            )
            detail_client = APIClient()
            detail_client.force_authenticate(user=admin_user)
            health_off = detail_client.get("/api/health/detail/").json()["model"]["stage2"]
            self.assertEqual(health_off["mode"], "off")
            self.assertEqual(health_off["policy"], "policy1")
            self.assertTrue(health_off["hash_ok"])

        # 2. SHADOW mode -> RF predicts PORTSCAN 0.92 (gated), CNN predicts DOS_DDOS 0.92 (HIGH) ->
        #    one CNN pass records rf_only, policy1, policy2; Alert & containment remain RF-driven!
        cnn_dos = np.array([0.02, 0.92, 0.02, 0.01, 0.01, 0.01, 0.01], dtype=np.float32)
        with patch.dict(os.environ, {"STAGE2_MODE": "shadow", "STAGE2_POLICY": "policy1"}):
            ev_sh = NetworkEvent.objects.create(
                tenant=self.tenant,
                source_ip="198.51.100.11",
                destination_ip="10.0.0.20",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data=self.complete_flow,
                log_hash="",
                event_source=NetworkEvent.Source.SURICATA,
            )
            with patch.object(classifier, "predict", return_value=("PORTSCAN", 0.92)), \
                 patch.object(classifier, "get_last_rf_probs", return_value={"PORTSCAN": 0.92, "BENIGN": 0.08}), \
                 patch.object(stage2_runtime, "_run_cnn", return_value=cnn_dos) as mock_cnn:
                classify_network_event(str(ev_sh.id))
                self.assertEqual(mock_cnn.call_count, 1)  # single CNN pass reused for policy1 & policy2

            ev_sh.refresh_from_db()
            self.assertEqual(ev_sh.ml_classification, "PORTSCAN")
            alert_sh = Alert.objects.get(network_event=ev_sh)
            self.assertEqual(alert_sh.attack_type, "PORTSCAN")
            self.assertTrue(alert_sh.playbook_gated)
            self.assertEqual(PlaybookExecution.objects.filter(alert=alert_sh).count(), 0)

            s2_log = MLInferenceLog.objects.get(network_event=ev_sh).stage2
            self.assertEqual(s2_log["mode"], "shadow")
            self.assertEqual(s2_log["rf_only"]["label"], "PORTSCAN")
            self.assertEqual(s2_log["rf_only"]["route"], "rf")
            self.assertEqual(s2_log["policy1"]["label"], "DOS_DDOS")
            self.assertEqual(s2_log["policy1"]["route"], "cnn")
            # Under policy2 PORTSCAN 0.92 is in R (>=0.9), so policy2 keeps RF!
            self.assertEqual(s2_log["policy2"]["label"], "PORTSCAN")
            self.assertEqual(s2_log["policy2"]["route"], "rf")

        # 3. ACTIVE mode (policy1) -> CNN DOS_DDOS 0.96 drives Alert & triggers containment; health loaded=True
        with patch.dict(os.environ, {"STAGE2_MODE": "active", "STAGE2_POLICY": "policy1"}):
            health_act = detail_client.get("/api/health/detail/").json()["model"]["stage2"]
            self.assertEqual(health_act["mode"], "active")
            self.assertEqual(health_act["policy"], "policy1")
            self.assertTrue(health_act["loaded"])
            self.assertTrue(health_act["hash_ok"])

            ev_act = NetworkEvent.objects.create(
                tenant=self.tenant,
                source_ip="198.51.100.12",
                destination_ip="10.0.0.20",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data=self.complete_flow,
                log_hash="",
                event_source=NetworkEvent.Source.SURICATA,
            )
            with patch.object(classifier, "predict", return_value=("PORTSCAN", 0.92)), \
                 patch.object(classifier, "get_last_rf_probs", return_value={"PORTSCAN": 0.92}), \
                 patch.object(stage2_runtime, "_run_cnn", return_value=cnn_dos):
                res_act = classify_network_event(str(ev_act.id))
            self.assertEqual(res_act["prediction"], "DOS_DDOS")
            ev_act.refresh_from_db()
            self.assertEqual(ev_act.ml_classification, "DOS_DDOS")
            alert_act = Alert.objects.get(network_event=ev_act)
            self.assertEqual(alert_act.attack_type, "DOS_DDOS")
            self.assertFalse(alert_act.playbook_gated)
            self.assertEqual(PlaybookExecution.objects.filter(alert=alert_act).count(), 1)

    def test_stage2_error_fallback_rate_limited_and_unscored_skipped(self):
        import os
        from unittest.mock import patch
        import detection.tasks as det_tasks
        from detection.core_ml.inference import ModelArtifactError, classifier
        from detection.core_ml.stage2 import stage2_runtime
        from detection.models import MLInferenceLog
        from detection.tasks import classify_network_event

        det_tasks._LAST_STAGE2_ERR_MONO = 0.0
        with patch.dict(os.environ, {"STAGE2_MODE": "active", "STAGE2_POLICY": "policy1"}):
            # Incomplete event -> UNSCORED, Stage2 never called
            ev_inc = NetworkEvent.objects.create(
                tenant=self.tenant,
                source_ip="198.51.100.13",
                destination_ip="10.0.0.20",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data={"proto": "TCP", "flow": {"duration": 1.0}},
                log_hash="",
                event_source=NetworkEvent.Source.SURICATA,
            )
            with patch.object(stage2_runtime, "score") as mock_s2:
                res_inc = classify_network_event(str(ev_inc.id))
                mock_s2.assert_not_called()
            self.assertEqual(res_inc["prediction"], "UNSCORED")

            # Two consecutive Stage-2 errors within 60s -> both fall back to RF, log only once!
            ev_err1 = NetworkEvent.objects.create(
                tenant=self.tenant,
                source_ip="198.51.100.14",
                destination_ip="10.0.0.20",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data=self.complete_flow,
                log_hash="",
                event_source=NetworkEvent.Source.SURICATA,
            )
            ev_err2 = NetworkEvent.objects.create(
                tenant=self.tenant,
                source_ip="198.51.100.15",
                destination_ip="10.0.0.20",
                protocol=NetworkEvent.Protocol.TCP,
                raw_data=self.complete_flow,
                log_hash="",
                event_source=NetworkEvent.Source.SURICATA,
            )
            with patch.object(classifier, "predict", return_value=("DOS_DDOS", 0.91)), \
                 patch.object(stage2_runtime, "score", side_effect=ModelArtifactError("bad sha")):
                with self.assertLogs("cybershield.detection.tasks", level="WARNING") as logs:
                    classify_network_event(str(ev_err1.id))
                    classify_network_event(str(ev_err2.id))
            stage2_warns = [r for r in logs.output if "Falling back to RF" in r]
            self.assertEqual(len(stage2_warns), 1)
            self.assertIsNone(MLInferenceLog.objects.get(network_event=ev_err1).stage2)
            self.assertEqual(Alert.objects.get(network_event=ev_err1).attack_type, "DOS_DDOS")
            self.assertEqual(Alert.objects.get(network_event=ev_err2).attack_type, "DOS_DDOS")


class ReplayHarnessTask5Test(TestCase):
    """Task 5: 300-flow synthetic replay verifying shadow exactness (<1e-5) and active gating."""

    def test_densest_slice_selection_and_300_flow_replay_exactness(self):
        import tempfile
        from pathlib import Path
        import numpy as np
        from detection.core_ml.inference import classifier
        from detection.core_ml.stage2 import stage2_runtime
        from detection.management.commands.replay_cic_features import (
            run_replay_on_slice,
            select_densest_attack_slice,
        )

        labels_probe = np.array([0] * 10 + [1] * 8 + [0] * 12, dtype=np.int64)
        s_i, e_i, cnt = select_densest_attack_slice(labels_probe, slice_size=10)
        self.assertEqual(cnt, 8)
        self.assertLessEqual(s_i, 10)
        self.assertGreaterEqual(e_i, 18)

        classifier.load()
        stage2_runtime.load()
        rng = np.random.default_rng(43)
        n_flows = 300
        # Multi-host ordered synthetic traffic around typical feature scales
        host_pool = [f"198.51.100.{10 + (i % 15)}" for i in range(n_flows)]
        raw_x = np.abs(
            rng.normal(
                loc=np.asarray(stage2_runtime._mean_f64),
                scale=np.maximum(np.asarray(stage2_runtime._std_f64) * 0.25, 1.0),
                size=(n_flows, len(stage2_runtime.feature_order)),
            )
        ).astype(np.float32)
        y_synth = np.zeros(n_flows, dtype=np.int64)
        y_synth[50:120] = 1   # DoS/DDoS cluster
        y_synth[180:220] = 2  # PortScan cluster

        with tempfile.TemporaryDirectory() as tmpdir:
            res = run_replay_on_slice(
                raw_features=raw_x,
                source_ips=host_pool,
                y_true=y_synth,
                slice_meta={"start_idx": 0, "end_idx": n_flows, "non_benign_count": 110},
                output_dir=Path(tmpdir),
                cleanup=True,
            )
            self.assertFalse(res["skew_flagged"])
            self.assertLess(res["cnn_prob_max_abs_diff"], 1e-5)
            for pname in ("rf_only", "policy1", "policy2"):
                self.assertEqual(res["policy_parity"][pname]["agreement_rate"], 1.0)
                self.assertEqual(res["policy_parity"][pname]["first_5_mismatches"], [])

            act = res["active_summary"]
            self.assertEqual(act["policy1_label_matches"], n_flows)
            self.assertEqual(act["gate_or_severity_violations"], 0)
            self.assertEqual(act["containment_outside_allowlist"], 0)
            self.assertEqual(act["containment_on_unscored"], 0)

            md_content = Path(res["md_path"]).read_text(encoding="utf-8")
            self.assertIn("Informational, Slice Only", md_content)


class IPEnrichmentTask4Test(TestCase):
    """Task 4: Public/private routing, GeoIP fallback, RDAP cache, owner RBAC, isolation, snapshot, CSV import."""

    def setUp(self):
        from rest_framework.test import APIClient

        self.client = APIClient()
        self.tenant_a = Tenant.objects.create(name="Enrich Org A", slug="enrich-a")
        self.tenant_b = Tenant.objects.create(name="Enrich Org B", slug="enrich-b")
        self.analyst = User.objects.create_user(
            email="enrich_analyst@test.local",
            password="StrongPassword!123",
            first_name="E",
            last_name="Analyst",
            role=User.Role.ANALYST,
            tenant=self.tenant_a,
        )
        self.investigator = User.objects.create_user(
            email="enrich_inv@test.local",
            password="StrongPassword!123",
            first_name="E",
            last_name="Investigator",
            role=User.Role.INVESTIGATOR,
            tenant=self.tenant_a,
        )
        self.org_mgr = User.objects.create_user(
            email="enrich_mgr@test.local",
            password="StrongPassword!123",
            first_name="E",
            last_name="Manager",
            role=User.Role.ORG_MANAGER,
            tenant=self.tenant_a,
        )
        self.sys_admin = User.objects.create_user(
            email="enrich_adm@test.local",
            password="StrongPassword!123",
            first_name="E",
            last_name="Admin",
            role=User.Role.SYS_ADMIN,
            tenant=self.tenant_a,
        )
        self.analyst_b = User.objects.create_user(
            email="enrich_b@test.local",
            password="StrongPassword!123",
            first_name="B",
            last_name="Analyst",
            role=User.Role.ANALYST,
            tenant=self.tenant_b,
        )

    def test_private_loopback_reserved_never_sent_externally_and_missing_geoip_graceful(self):
        from unittest.mock import patch
        from django.test import override_settings
        from detection.enrichment import APPROX_NOTE, enrich_ip

        non_public = ("10.0.0.5", "192.168.1.25", "172.16.0.10", "127.0.0.1", "169.254.1.1", "224.0.0.1", "240.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:192.168.1.9")
        with override_settings(GEOIP_PATH="/nonexistent/geoip/dir"):
            with patch("detection.enrichment.requests.get", side_effect=AssertionError("must not call external network")) as mock_get:
                for ip in non_public:
                    out = enrich_ip(self.tenant_a, ip, user_role="ANALYST")
                    self.assertEqual(out["rdap_status"], "skipped_internal")
                    self.assertEqual(out["geoip_status"], "skipped_internal")
                    self.assertEqual(out["note"], APPROX_NOTE)
                mock_get.assert_not_called()

            # Public IP with missing GeoIP files degrades gracefully
            with patch("detection.enrichment.requests.get", side_effect=TimeoutError("rdap down")):
                pub_out = enrich_ip(self.tenant_a, "8.8.8.8", user_role="ANALYST")
            self.assertEqual(pub_out["scope"], "external_public")
            self.assertEqual(pub_out["geoip_status"], "unavailable")
            self.assertEqual(pub_out["rdap_status"], "unavailable")
            self.assertEqual(pub_out["note"], APPROX_NOTE)

    def test_rdap_parsing_7day_cache_and_snapshot_in_bundle(self):
        from datetime import timedelta
        from unittest.mock import MagicMock, patch
        from django.utils import timezone
        from detection.enrichment import APPROX_NOTE, enrich_ip
        from detection.models import IPEnrichmentCache
        from forensics.services import compute_bundle_sha256, escalate_alert

        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        mock_resp.json.return_value = {
            "name": "EXAMPLE-NET",
            "country": "US",
            "entities": [
                {
                    "roles": ["registrant"],
                    "entities": [
                        {
                            "roles": ["abuse"],
                            "vcardArray": ["vcard", [["email", {}, "text", "abuse@example.net"]]],
                        }
                    ],
                }
            ],
        }

        with patch("detection.enrichment.requests.get", return_value=mock_resp) as m_get:
            r1 = enrich_ip(self.tenant_a, "93.184.216.34", user_role="ANALYST")
            self.assertEqual(m_get.call_count, 1)
            self.assertEqual(m_get.call_args.kwargs["timeout"], 3.0)
            self.assertEqual(r1["abuse_contact"], "abuse@example.net")
            self.assertEqual(r1["organization"], "EXAMPLE-NET")
            self.assertFalse(r1["rdap_cached"])
            self.assertEqual(r1["note"], APPROX_NOTE)

            # Second lookup within 7 days uses DB cache (0 HTTP calls)
            r2 = enrich_ip(self.tenant_a, "93.184.216.34", user_role="ANALYST")
            self.assertEqual(m_get.call_count, 1)
            self.assertTrue(r2["rdap_cached"])
            self.assertEqual(r2["abuse_contact"], "abuse@example.net")

            # Escalated ForensicCase stores snapshot + timestamp covered by bundle_sha256
            alert = Alert.objects.create(
                tenant=self.tenant_a,
                title="Public Attack",
                severity=Alert.Severity.HIGH,
                attack_type=Alert.AttackType.DOS_DDOS,
                source_ip="93.184.216.34",
                ml_confidence=0.91,
            )
            case = escalate_alert(alert, self.analyst)
            snap = case.evidence_bundle.get("source_ip_enrichment")
            self.assertIsNotNone(snap)
            self.assertIn("snapshot_at", snap)
            self.assertEqual(snap["abuse_contact"], "abuse@example.net")
            self.assertEqual(case.bundle_sha256, compute_bundle_sha256(case.evidence_bundle))

            tampered = dict(case.evidence_bundle)
            tampered["source_ip_enrichment"] = {**snap, "abuse_contact": "tampered@evil.org"}
            self.assertNotEqual(case.bundle_sha256, compute_bundle_sha256(tampered))

            # Expired cache (> 7 days) re-fetches
            IPEnrichmentCache.objects.filter(ip_address="93.184.216.34").update(
                expires_at=timezone.now() - timedelta(minutes=1)
            )
            enrich_ip(self.tenant_a, "93.184.216.34", user_role="ANALYST")
            self.assertEqual(m_get.call_count, 2)

    def test_internal_asset_rbac_tenant_isolation_and_csv_import(self):
        import tempfile
        from io import StringIO
        from pathlib import Path
        from django.core.management import call_command
        from core.models import NetworkAsset

        csv_body = (
            "ip,mac,hostname,device_label,owner_name,location_label,criticality,last_seen\n"
            "192.168.10.42,AA:BB:CC:DD:EE:01,tally-pc-01,Tally Finance PC,Ramesh Kumar,Accounts Room 2,HIGH,2026-12-15T09:00:00Z\n"
            "bad-ip,AA:BB:CC:DD:EE:02,bad-host,Bad Device,Nobody,Lab,LOW,2026-12-15T09:00:00Z\n"
            "192.168.10.43,not-a-mac,bad-mac,Bad MAC,Nobody,Lab,LOW,2026-12-15T09:00:00Z\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as tf:
            tf.write(csv_body)
            csv_path = Path(tf.name)
        self.addCleanup(lambda: csv_path.unlink(missing_ok=True))

        # Dry-run validates without writing
        dry_out, dry_err = StringIO(), StringIO()
        call_command(
            "import_assets", "--csv", str(csv_path), "--tenant", self.tenant_a.slug,
            "--source", "DHCP", "--dry-run", stdout=dry_out, stderr=dry_err,
        )
        self.assertIn("DRY-RUN", dry_out.getvalue())
        self.assertIn("created=1", dry_out.getvalue())
        self.assertIn("errors=2", dry_out.getvalue())
        self.assertEqual(NetworkAsset.objects.filter(tenant=self.tenant_a).count(), 0)

        # Real import persists valid row and skips invalid rows
        real_out = StringIO()
        call_command(
            "import_assets", "--csv", str(csv_path), "--tenant", self.tenant_a.slug,
            "--source", "DHCP", stdout=real_out, stderr=StringIO(),
        )
        self.assertIn("created=1", real_out.getvalue())
        asset = NetworkAsset.objects.get(tenant=self.tenant_a, ip_address="192.168.10.42")
        self.assertEqual(asset.mac, "aa:bb:cc:dd:ee:01")
        self.assertEqual(asset.owner_name, "Ramesh Kumar")

        alert_priv = Alert.objects.create(
            tenant=self.tenant_a,
            title="Internal PortScan",
            severity=Alert.Severity.MEDIUM,
            attack_type=Alert.AttackType.PORTSCAN,
            source_ip="192.168.10.42",
        )

        # ANALYST sees device & location, NEVER owner_name
        self.client.force_authenticate(user=self.analyst)
        r_ana = self.client.get(f"/api/alerts/{alert_priv.id}/source-info/")
        self.assertEqual(r_ana.status_code, 200)
        self.assertTrue(r_ana.data["asset_found"])
        self.assertEqual(r_ana.data["asset"]["device_label"], "Tally Finance PC")
        self.assertEqual(r_ana.data["asset"]["location_label"], "Accounts Room 2")
        self.assertNotIn("owner_name", r_ana.data["asset"])

        # INVESTIGATOR, ORG_MANAGER, SYS_ADMIN see owner_name
        for priv_user in (self.investigator, self.org_mgr, self.sys_admin):
            self.client.force_authenticate(user=priv_user)
            r_priv = self.client.get(f"/api/alerts/{alert_priv.id}/source-info/")
            self.assertEqual(r_priv.status_code, 200)
            self.assertEqual(r_priv.data["asset"]["owner_name"], "Ramesh Kumar")

        # Tenant isolation: tenant B analyst gets 404
        self.client.force_authenticate(user=self.analyst_b)
        r_cross = self.client.get(f"/api/alerts/{alert_priv.id}/source-info/")
        self.assertEqual(r_cross.status_code, 404)


class LabModePrivateCidrsTask1Test(TestCase):
    """Task 1: PRIVATE_BLOCK_ALLOWED_CIDRS allows scoped RFC1918 lab CIDRs while keeping all safety invariants."""

    def setUp(self):
        self.tenant = Tenant.objects.create(name="Lab Org", slug="lab-org")

    def test_default_empty_refuses_private_and_lab_cidr_preserves_always_refused(self):
        from django.test import override_settings
        from detection.containment import is_blockable_ip
        from detection.models import IPAllowlist

        # Default EMPTY setting refuses private RFC1918 IPs
        self.assertFalse(is_blockable_ip(self.tenant, "192.168.56.20")[0])
        self.assertFalse(is_blockable_ip(self.tenant, "10.0.0.5")[0])

        IPAllowlist.objects.create(tenant=self.tenant, ip_or_cidr="192.168.56.10", reason="Lab host")
        with override_settings(
            PRIVATE_BLOCK_ALLOWED_CIDRS=["192.168.56.0/24", "127.0.0.0/8"],
            PLATFORM_OWN_IPS=["192.168.56.2"],
        ):
            # Attacker IP inside allowed lab CIDR becomes blockable
            self.assertTrue(is_blockable_ip(self.tenant, "192.168.56.50")[0])
            # Other private RFC1918 outside allowed lab CIDR stays refused
            self.assertFalse(is_blockable_ip(self.tenant, "10.0.0.5")[0])
            # Always-refused categories remain refused even if overlapping allowed lab CIDRs
            self.assertFalse(is_blockable_ip(self.tenant, "127.0.0.1")[0])
            self.assertFalse(is_blockable_ip(self.tenant, "169.254.1.5")[0])
            self.assertFalse(is_blockable_ip(self.tenant, "224.0.0.1")[0])
            self.assertFalse(is_blockable_ip(self.tenant, "240.0.0.1")[0])
            self.assertFalse(is_blockable_ip(self.tenant, "192.168.56.2")[0])   # platform IP
            self.assertFalse(is_blockable_ip(self.tenant, "192.168.56.10")[0])  # allowlisted IP


class FloodProtectionAndDedupTask2Test(TestCase):
    """Task 2: 10-min REJECTED dedup + repeat_count, 1/min aggregated logging, and active/queued dedup."""

    def setUp(self):
        self.tenant = Tenant.objects.create(name="Dedup Org", slug="dedup-org")

    def test_rejected_execution_dedup_repeat_counter_and_aggregated_logging(self):
        from datetime import timedelta
        from unittest.mock import patch
        from django.utils import timezone
        import detection.tasks as det_tasks
        from detection.models import Playbook, PlaybookExecution
        from detection.tasks import execute_playbook

        pb = Playbook.objects.create(
            tenant=self.tenant,
            name="Dedup PB",
            trigger_mode=Playbook.TriggerMode.MANUAL,
            commands=["echo DROP {ip}"],
        )

        # Reset aggregator state cleanly
        det_tasks._LAST_REJECT_LOG_MONO = 0.0
        det_tasks._REJECT_AGG_COUNTS.clear()

        # 3 rejections inside 60s -> 1 PlaybookExecution with repeat_count=3, only 1 warning log
        with patch("detection.tasks.time.monotonic", side_effect=[100.0, 101.0, 102.0, 165.0]):
            with self.assertLogs("cybershield.detection.tasks", level="WARNING") as logs:
                id1 = execute_playbook(str(pb.id), target_ip="192.168.1.99", dry_run=False)
                id2 = execute_playbook(str(pb.id), target_ip="192.168.1.99", dry_run=False)
                id3 = execute_playbook(str(pb.id), target_ip="192.168.1.99", dry_run=False)
                # 4th call at t=165s (>60s later) flushes aggregated count=1 + prior suppressed 2
                det_tasks._log_rejected_aggregated(self.tenant.id, "192.168.1.99", "flush-check")

        self.assertEqual(id1, id2)
        self.assertEqual(id2, id3)
        qs = PlaybookExecution.objects.filter(playbook=pb, status=PlaybookExecution.ExecStatus.REJECTED)
        self.assertEqual(qs.count(), 1)
        self.assertEqual(qs.first().repeat_count, 3)

        reject_logs = [l for l in logs.output if "Playbook REJECTED Summary" in l]
        self.assertEqual(len(reject_logs), 2)
        self.assertIn("total=3", reject_logs[1])

        # Backdate beyond 10 minutes -> creates a new 2nd REJECTED record
        PlaybookExecution.objects.filter(pk=id1).update(
            executed_at=timezone.now() - timedelta(minutes=11)
        )
        id4 = execute_playbook(str(pb.id), target_ip="192.168.1.99", dry_run=False)
        self.assertNotEqual(id1, id4)
        self.assertEqual(qs.count(), 2)

    def test_active_block_and_queued_command_are_deduplicated(self):
        from datetime import timedelta
        from django.utils import timezone
        from detection.models import BlockCommand, EnforcementAgent, IPBlocklist, Playbook, PlaybookExecution
        from detection.tasks import execute_playbook

        pb = Playbook.objects.create(
            tenant=self.tenant,
            name="Agent Dedup PB",
            trigger_mode=Playbook.TriggerMode.MANUAL,
            commands=["echo DROP {ip}"],
        )
        EnforcementAgent.objects.create(
            tenant=self.tenant,
            name="gw-dedup",
            api_key_hash=EnforcementAgent.hash_key("dedup-key"),
            last_seen=timezone.now() - timedelta(seconds=30),
            is_active=True,
        )

        # Trigger twice for the same public IP -> only 1 QUEUED BlockCommand, 1 IPBlocklist, 1 PlaybookExecution
        eid1 = execute_playbook(str(pb.id), target_ip="198.51.100.77", dry_run=False)
        eid2 = execute_playbook(str(pb.id), target_ip="198.51.100.77", dry_run=False)

        self.assertEqual(eid1, eid2)
        self.assertEqual(
            BlockCommand.objects.filter(
                tenant=self.tenant, ip="198.51.100.77", status=BlockCommand.Status.QUEUED
            ).count(),
            1,
        )
        self.assertEqual(IPBlocklist.objects.filter(tenant=self.tenant, ip_address="198.51.100.77", is_active=True).count(), 1)
        ex = PlaybookExecution.objects.get(pk=eid1)
        self.assertEqual(ex.repeat_count, 2)


class AssetRiskAnalyticsTask1Test(TestCase):
    """Task 1: GET /api/analytics/asset-risk/ empty data, one asset, isolation, ordering, projection shape."""

    def setUp(self):
        from rest_framework.test import APIClient

        self.client = APIClient()
        self.tenant_a = Tenant.objects.create(name="Risk Org A", slug="risk-a")
        self.tenant_b = Tenant.objects.create(name="Risk Org B", slug="risk-b")
        self.analyst_a = User.objects.create_user(
            email="risk_a@test.local",
            password="StrongPassword!123",
            first_name="Risk",
            last_name="A",
            role=User.Role.ANALYST,
            tenant=self.tenant_a,
        )
        self.investigator_a = User.objects.create_user(
            email="risk_inv@test.local",
            password="StrongPassword!123",
            first_name="Risk",
            last_name="Investigator",
            role=User.Role.INVESTIGATOR,
            tenant=self.tenant_a,
        )
        self.org_mgr_a = User.objects.create_user(
            email="risk_mgr@test.local",
            password="StrongPassword!123",
            first_name="Risk",
            last_name="Manager",
            role=User.Role.ORG_MANAGER,
            tenant=self.tenant_a,
        )
        self.sys_admin_a = User.objects.create_user(
            email="risk_adm@test.local",
            password="StrongPassword!123",
            first_name="Risk",
            last_name="Admin",
            role=User.Role.SYS_ADMIN,
            tenant=self.tenant_a,
        )
        self.no_tenant_user = User.objects.create_user(
            email="risk_notenant@test.local",
            password="StrongPassword!123",
            first_name="Risk",
            last_name="Orphan",
            role=User.Role.ANALYST,
            tenant=None,
        )

        self.analyst_b = User.objects.create_user(
            email="risk_b@test.local",
            password="StrongPassword!123",
            first_name="Risk",
            last_name="B",
            role=User.Role.ANALYST,
            tenant=self.tenant_b,
        )

    def test_empty_one_asset_isolation_ordering_and_projection_shape(self):
        import json
        from datetime import timedelta
        from django.utils import timezone
        from core.models import NetworkAsset

        # Auth & full role matrix check (ANALYST, INVESTIGATOR, ORG_MANAGER, SYS_ADMIN -> 200; no-tenant -> 403)
        self.assertIn(self.client.get("/api/analytics/asset-risk/?days=30").status_code, (401, 403))
        for role_user in (self.analyst_a, self.investigator_a, self.org_mgr_a, self.sys_admin_a):
            self.client.force_authenticate(user=role_user)
            self.assertEqual(self.client.get("/api/analytics/asset-risk/?days=30").status_code, 200)
        self.client.force_authenticate(user=self.no_tenant_user)
        self.assertEqual(self.client.get("/api/analytics/asset-risk/?days=30").status_code, 403)

        # 1. Empty data
        self.client.force_authenticate(user=self.analyst_a)
        r_empty = self.client.get("/api/analytics/asset-risk/?days=14")
        self.assertEqual(r_empty.status_code, 200)
        self.assertEqual(r_empty.data["top_assets"], [])
        self.assertEqual(len(r_empty.data["daily_series"]), 14)
        self.assertEqual(len(r_empty.data["trend_projection_7d"]), 7)
        self.assertTrue(all(p["projected_alerts"] == 0.0 for p in r_empty.data["trend_projection_7d"]))
        self.assertEqual(r_empty.data["projection_label"], "trend-based projection")
        self.assertNotIn("AI prediction", json.dumps(r_empty.data))

        # 2. One asset + unresolved destination IP grouped as "unknown" + tenant isolation
        asset_tally = NetworkAsset.objects.create(
            tenant=self.tenant_a,
            asset_name="Tally Server",
            device_label="Tally Server",
            ip_address="10.0.10.5",
            criticality=NetworkAsset.Criticality.CRITICAL,
            location_label="Accounts",
        )
        asset_b = NetworkAsset.objects.create(
            tenant=self.tenant_b,
            asset_name="Tenant B Vault",
            device_label="Tenant B Vault",
            ip_address="10.0.99.9",
            criticality=NetworkAsset.Criticality.CRITICAL,
        )
        Alert.objects.create(
            tenant=self.tenant_a,
            title="BruteForce on Tally",
            severity=Alert.Severity.CRITICAL,
            source_ip="198.51.100.1",
            destination_ip="10.0.10.5",
        )
        Alert.objects.create(
            tenant=self.tenant_a,
            title="Probe on Unregistered",
            severity=Alert.Severity.LOW,
            source_ip="198.51.100.2",
            destination_ip="10.0.10.200",
        )
        Alert.objects.create(
            tenant=self.tenant_b,
            title="Tenant B Secret Alert",
            severity=Alert.Severity.CRITICAL,
            source_ip="198.51.100.3",
            destination_ip="10.0.99.9",
        )

        r_one = self.client.get("/api/analytics/asset-risk/?days=30")
        self.assertEqual(r_one.status_code, 200)
        labels = [a["asset_label"] for a in r_one.data["top_assets"]]
        self.assertEqual(labels, ["Tally Server", "unknown"])
        self.assertNotIn("Tenant B Vault", labels)
        self.assertEqual(r_one.data["top_assets"][0]["asset_id"], asset_tally.asset_id)
        self.assertEqual(r_one.data["top_assets"][0]["risk_score"], 100.0)
        self.assertEqual(r_one.data["top_assets"][0]["severity_totals"]["CRITICAL"], 1)
        self.assertEqual(r_one.data["top_assets"][1]["unresolved_ips"], ["10.0.10.200"])
        self.assertEqual(len(r_one.data["top_assets"][0]["daily_counts"]), 30)
        self.assertEqual(len(r_one.data["top_assets"][0]["trend_projection_7d"]), 7)
        self.assertTrue(
            all(p["projected_alerts"] >= 0.0 and p["label"] == "trend-based projection"
                for p in r_one.data["top_assets"][0]["trend_projection_7d"])
        )

        # 3. Ordering & top-10 cap across 12 assets (older/lower assets rank below recent/higher)
        for idx in range(12):
            ip_a = f"10.0.20.{idx + 1}"
            NetworkAsset.objects.create(
                tenant=self.tenant_a,
                asset_name=f"Node-{idx:02d}",
                device_label=f"Node-{idx:02d}",
                ip_address=ip_a,
                criticality=NetworkAsset.Criticality.LOW if idx < 6 else NetworkAsset.Criticality.HIGH,
            )
            al = Alert.objects.create(
                tenant=self.tenant_a,
                title=f"Alert-{idx}",
                severity=Alert.Severity.LOW if idx < 6 else Alert.Severity.HIGH,
                destination_ip=ip_a,
            )
            if idx < 6:
                Alert.objects.filter(pk=al.pk).update(created_at=timezone.now() - timedelta(days=20))

        r_top = self.client.get("/api/analytics/asset-risk/?days=30")
        self.assertEqual(r_top.status_code, 200)
        self.assertEqual(len(r_top.data["top_assets"]), 10)
        scores = [a["risk_score"] for a in r_top.data["top_assets"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        _ = asset_b


class GeoIPProviderNeutralTask1Test(TestCase):
    """Task 1: maxminddb auto-detection, DB-IP/GeoLite2 attribution, geoip_status & geoip_update."""

    def test_autodetect_by_metadata_shared_layout_attribution_and_private_skip(self):
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch
        from django.test import override_settings
        from detection.enrichment import enrich_ip, inspect_geoip_directory

        tenant = Tenant.objects.create(name="Geo Org", slug="geo-org")
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "aa_old_city.mmdb").write_bytes(b"stub")
            (root / "arbitrary_one.mmdb").write_bytes(b"stub")
            (root / "second_db.mmdb").write_bytes(b"stub")

            def fake_open(path_str):
                name = Path(path_str).name
                reader = MagicMock()
                reader.__enter__ = MagicMock(return_value=reader)
                reader.__exit__ = MagicMock(return_value=False)
                if name == "aa_old_city.mmdb":
                    reader.metadata.return_value = SimpleNamespace(
                        database_type="GeoLite2-City",
                        build_epoch=1600000000,
                    )
                    reader.get.return_value = {
                        "country": {"names": {"en": "OldCountry"}, "iso_code": "OC"},
                        "city": {"names": {"en": "OldCity"}},
                    }
                elif name == "arbitrary_one.mmdb":
                    reader.metadata.return_value = SimpleNamespace(
                        database_type="DBIP-City-Lite",
                        build_epoch=1700000000,
                    )
                    reader.get.return_value = {
                        "country": {"names": {"en": "India"}, "iso_code": "IN"},
                        "city": {"names": {"en": "Kochi"}},
                    }
                else:
                    reader.metadata.return_value = SimpleNamespace(
                        database_type="GeoLite2-ASN",
                        build_epoch=1700000000,
                    )
                    reader.get.return_value = {
                        "autonomous_system_number": 9829,
                        "autonomous_system_organization": "BSNL Internet",
                    }
                return reader

            with override_settings(GEOIP_PATH=tmpdir):
                with patch("maxminddb.open_database", side_effect=fake_open) as m_open, \
                     patch("detection.enrichment.requests.get") as m_get:
                    m_get.return_value = MagicMock(status_code=200, json=lambda: {"entities": []})

                    inspected = inspect_geoip_directory()
                    self.assertEqual(len(inspected), 3)
                    types = {item["database_type"] for item in inspected}
                    self.assertEqual(types, {"GeoLite2-City", "DBIP-City-Lite", "GeoLite2-ASN"})

                    res = enrich_ip(tenant, "8.8.8.8", user_role="ANALYST")
                    self.assertEqual(res["country"], "India")
                    self.assertEqual(res["city"], "Kochi")
                    self.assertEqual(res["asn"], 9829)
                    self.assertEqual(res["organization"], "BSNL Internet")
                    self.assertEqual(res["provider"], "DB-IP + GeoLite2")
                    self.assertIn("https://db-ip.com", res["attribution"])
                    self.assertIn("https://www.maxmind.com", res["attribution"])

                    # Private IP never hits maxminddb or RDAP
                    open_before = m_open.call_count
                    get_before = m_get.call_count
                    priv = enrich_ip(tenant, "10.20.30.40", user_role="ANALYST")
                    self.assertEqual(priv["scope"], "private")
                    self.assertEqual(m_open.call_count, open_before)
                    self.assertEqual(m_get.call_count, get_before)

    def test_geoip_status_warns_over_60_days_and_geoip_update_fallback_atomic(self):
        import gzip
        import tempfile
        import time
        from io import StringIO
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch
        from django.core.management import call_command
        from django.test import override_settings

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "old_city.mmdb").write_bytes(b"old-data")
            old_epoch = int(time.time()) - (75 * 86400)

            def fake_open_status(_path):
                r = MagicMock()
                r.__enter__ = MagicMock(return_value=r)
                r.__exit__ = MagicMock(return_value=False)
                r.metadata.return_value = SimpleNamespace(
                    database_type="DBIP-City-Lite",
                    build_epoch=old_epoch,
                )
                return r

            with override_settings(GEOIP_PATH=tmpdir):
                out, err = StringIO(), StringIO()
                with patch("maxminddb.open_database", side_effect=fake_open_status):
                    call_command("geoip_status", stdout=out, stderr=err)
                self.assertIn("old_city.mmdb", out.getvalue())
                self.assertIn("[WARN]", err.getvalue())

                # Mock download: current month -> 404, previous month -> 200 valid gzip
                payload = gzip.compress(b"valid-mmdb-binary-content")
                resp_404 = MagicMock(status_code=404)
                resp_200 = MagicMock(status_code=200)
                resp_200.iter_content.return_value = [payload]

                def fake_open_verify(_path):
                    r = MagicMock()
                    r.__enter__ = MagicMock(return_value=r)
                    r.__exit__ = MagicMock(return_value=False)
                    r.metadata.return_value = SimpleNamespace(
                        database_type="DBIP-City-Lite",
                        build_epoch=int(time.time()),
                    )
                    return r

                upd_out = StringIO()
                with patch("detection.management.commands.geoip_update.requests.get", side_effect=[resp_404, resp_200]) as m_get, \
                     patch("maxminddb.open_database", side_effect=fake_open_verify):
                    call_command("geoip_update", stdout=upd_out)

                self.assertEqual(m_get.call_count, 2)
                dest = root / "dbip-city-lite.mmdb"
                self.assertTrue(dest.exists())
                self.assertEqual(dest.read_bytes(), b"valid-mmdb-binary-content")
                self.assertIn("dbip-city-lite.mmdb", upd_out.getvalue())


class SeedDemoFirmTask2Test(TestCase):
    """Task 2: seed_demo_firm refuses without DEMO_SEED_PASSWORD, idempotent, valid chain, no containment."""

    def test_refuses_without_demo_seed_password(self):
        import os
        from unittest.mock import patch
        from django.core.management import call_command
        from django.core.management.base import CommandError

        env_clean = {k: v for k, v in os.environ.items() if k != "DEMO_SEED_PASSWORD"}
        with patch.dict(os.environ, env_clean, clear=True):
            with self.assertRaises(CommandError):
                call_command("seed_demo_firm")

    def test_idempotent_valid_chain_no_containment_and_tenant_isolation(self):
        import os
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command
        from rest_framework.test import APIClient
        from core.models import NetworkAsset
        from detection.models import BlockCommand, IPBlocklist, PlaybookExecution
        from ingestion.models import NetworkEvent
        from ingestion.utils import verify_event_chain

        secret_pw = "SyntheticDemoPw!999"
        with patch.dict(os.environ, {"DEMO_SEED_PASSWORD": secret_pw}):
            out1 = StringIO()
            call_command("seed_demo_firm", stdout=out1)
            self.assertNotIn(secret_pw, out1.getvalue())

            tenant = Tenant.objects.get(slug="demo-ca-firm")
            self.assertEqual(tenant.name, "Demo CA Firm (synthetic data)")
            self.assertEqual(User.objects.filter(tenant=tenant).count(), 4)
            self.assertEqual(NetworkAsset.objects.filter(tenant=tenant).count(), 15)
            alert_count_1 = Alert.objects.filter(tenant=tenant).count()
            event_count_1 = NetworkEvent.objects.filter(tenant=tenant).count()
            self.assertGreaterEqual(alert_count_1, 30)
            self.assertEqual(alert_count_1, event_count_1)
            self.assertEqual(PlaybookExecution.objects.filter(alert__tenant=tenant).count(), 0)
            self.assertEqual(IPBlocklist.objects.filter(tenant=tenant).count(), 0)
            self.assertEqual(BlockCommand.objects.filter(tenant=tenant).count(), 0)

            # Second run must be completely idempotent
            out2 = StringIO()
            call_command("seed_demo_firm", stdout=out2)
            self.assertNotIn(secret_pw, out2.getvalue())
            self.assertEqual(Alert.objects.filter(tenant=tenant).count(), alert_count_1)
            self.assertEqual(NetworkEvent.objects.filter(tenant=tenant).count(), event_count_1)
            self.assertEqual(User.objects.filter(tenant=tenant).count(), 4)
            self.assertEqual(NetworkAsset.objects.filter(tenant=tenant).count(), 15)
            self.assertIn("alerts_created=0", out2.getvalue())

        # Hash chain must verify cleanly
        chain_res = verify_event_chain(tenant)
        self.assertTrue(chain_res["valid"], chain_res)
        self.assertEqual(chain_res["checked_count"], event_count_1)

        # Verify expected burst documentation-range sources and internal port scan exist
        self.assertTrue(Alert.objects.filter(tenant=tenant, source_ip__startswith="192.0.2.").exists())
        self.assertTrue(Alert.objects.filter(tenant=tenant, source_ip__startswith="198.51.100.").exists())
        self.assertTrue(Alert.objects.filter(tenant=tenant, source_ip__startswith="203.0.113.").exists())
        self.assertTrue(
            Alert.objects.filter(
                tenant=tenant, source_ip="10.20.3.30", attack_type=Alert.AttackType.PORTSCAN
            ).exists()
        )

        # Tenant isolation check: another tenant sees zero [DEMO] assets or alerts
        other_tenant = Tenant.objects.create(name="Other CA Firm", slug="other-ca-firm")
        other_user = User.objects.create_user(
            email="other@other-ca-firm.local",
            password="StrongPassword!123",
            first_name="Other",
            last_name="Analyst",
            role=User.Role.ANALYST,
            tenant=other_tenant,
        )
        client = APIClient()
        client.force_authenticate(user=other_user)
        r_alerts = client.get("/api/detection/alerts/")
        self.assertEqual(r_alerts.status_code, 200)
        items = r_alerts.data.get("results", r_alerts.data)
        self.assertEqual(len(items), 0)
        r_risk = client.get("/api/analytics/asset-risk/?days=30")
        self.assertEqual(r_risk.status_code, 200)
        self.assertEqual(r_risk.data["top_assets"], [])


class ContainmentModeHealthTask2Test(TestCase):
    """Task 2: /api/health/ exposes cache state & /api/detection/enforcement/mode/ is tenant-scoped."""

    def setUp(self):
        from rest_framework.test import APIClient

        self.client = APIClient()
        self.tenant_a = Tenant.objects.create(name="Mode Org A", slug="mode-a")
        self.tenant_b = Tenant.objects.create(name="Mode Org B", slug="mode-b")
        self.analyst = User.objects.create_user(
            email="mode_analyst@test.local",
            password="StrongPassword!123",
            first_name="A",
            last_name="Analyst",
            role=User.Role.ANALYST,
            tenant=self.tenant_a,
        )
        self.manager = User.objects.create_user(
            email="mode_mgr@test.local",
            password="StrongPassword!123",
            first_name="A",
            last_name="Mgr",
            role=User.Role.ORG_MANAGER,
            tenant=self.tenant_a,
        )
        self.sysadmin = User.objects.create_user(
            email="mode_adm@test.local",
            password="StrongPassword!123",
            first_name="A",
            last_name="Adm",
            role=User.Role.SYS_ADMIN,
            tenant=self.tenant_a,
        )

    def test_health_includes_cache_and_containment_mode_endpoint(self):
        from datetime import timedelta
        from django.utils import timezone
        from detection.models import EnforcementAgent

        h_resp = self.client.get("/api/health/")
        self.assertEqual(h_resp.status_code, 200)
        h_json = h_resp.json()
        self.assertEqual(set(h_json.keys()), {"status"})
        self.assertIn(h_json["status"], ("ok", "degraded"))

        # /api/health/detail/ denies anonymous & ANALYST, allows ORG_MANAGER & SYS_ADMIN
        self.assertIn(self.client.get("/api/health/detail/").status_code, (401, 403))
        self.client.force_authenticate(user=self.analyst)
        self.assertEqual(self.client.get("/api/health/detail/").status_code, 403)
        self.client.force_authenticate(user=self.manager)
        hd_resp = self.client.get("/api/health/detail/")
        self.assertEqual(hd_resp.status_code, 200)
        hd_json = hd_resp.json()
        self.assertIn("cache", hd_json)
        self.assertIn("status", hd_json["cache"])
        self.assertIn("version", hd_json)
        self.assertIn("stage2", hd_json["model"])
        import sklearn
        from unittest.mock import patch

        self.assertEqual(hd_json["runtime_sklearn_version"], sklearn.__version__)
        self.assertEqual(hd_json["trained_sklearn_version"], "1.9.0")
        self.assertTrue(hd_json["sklearn_version_match"])
        with patch.object(sklearn, "__version__", "0.0.0-mismatch"):
            mm_json = self.client.get("/api/health/detail/").json()
            self.assertEqual(mm_json["runtime_sklearn_version"], "0.0.0-mismatch")
            self.assertEqual(mm_json["trained_sklearn_version"], "1.9.0")
            self.assertFalse(mm_json["sklearn_version_match"])
            self.assertEqual(set(self.client.get("/api/health/").json().keys()), {"status"})
        self.client.force_authenticate(user=None)

        # Role gating: unauthenticated & ANALYST denied; ORG_MANAGER & SYS_ADMIN allowed
        self.assertIn(self.client.get("/api/detection/enforcement/mode/").status_code, (401, 403))
        self.client.force_authenticate(user=self.analyst)
        self.assertEqual(self.client.get("/api/detection/enforcement/mode/").status_code, 403)

        # Agent in tenant B must NOT make tenant A connected
        EnforcementAgent.objects.create(
            tenant=self.tenant_b,
            name="b-agent",
            api_key_hash=EnforcementAgent.hash_key("secret-b-key"),
            last_seen=timezone.now(),
            is_active=True,
        )

        self.client.force_authenticate(user=self.manager)
        r_sim = self.client.get("/api/detection/enforcement/mode/")
        self.assertEqual(r_sim.status_code, 200)
        self.assertEqual(r_sim.data["mode"], "simulated")
        self.assertFalse(r_sim.data["agent_connected"])
        self.assertNotIn("api_key_hash", r_sim.data)

        # Recent active agent in tenant A -> mode="agent"
        agent_a = EnforcementAgent.objects.create(
            tenant=self.tenant_a,
            name="a-agent",
            api_key_hash=EnforcementAgent.hash_key("secret-a-key"),
            last_seen=timezone.now() - timedelta(minutes=1),
            is_active=True,
        )
        self.client.force_authenticate(user=self.sysadmin)
        r_conn = self.client.get("/api/detection/enforcement/mode/")
        self.assertEqual(r_conn.status_code, 200)
        self.assertEqual(r_conn.data["mode"], "agent")
        self.assertTrue(r_conn.data["agent_connected"])
        self.assertEqual(r_conn.data["agent_name"], "a-agent")

        # Stale agent (>5 min) falls back to simulated
        agent_a.last_seen = timezone.now() - timedelta(minutes=10)
        agent_a.save(update_fields=["last_seen"])
        r_stale = self.client.get("/api/detection/enforcement/mode/")
        self.assertEqual(r_stale.status_code, 200)
        self.assertEqual(r_stale.data["mode"], "simulated")
        self.assertFalse(r_stale.data["agent_connected"])


class EnforcementManagementTask3Test(TestCase):
    """Task 3: tenant-isolated agents, block commands, and IP allowlist management."""

    def setUp(self):
        from rest_framework.test import APIClient

        self.client = APIClient()
        self.tenant_a = Tenant.objects.create(name="Enforce Org A", slug="enf-a")
        self.tenant_b = Tenant.objects.create(name="Enforce Org B", slug="enf-b")
        self.analyst_a = User.objects.create_user(
            email="enf_ana@test.local",
            password="StrongPassword!123",
            first_name="A",
            last_name="Analyst",
            role=User.Role.ANALYST,
            tenant=self.tenant_a,
        )
        self.manager_a = User.objects.create_user(
            email="enf_mgr@test.local",
            password="StrongPassword!123",
            first_name="A",
            last_name="Manager",
            role=User.Role.ORG_MANAGER,
            tenant=self.tenant_a,
        )
        self.admin_b = User.objects.create_user(
            email="enf_adm_b@test.local",
            password="StrongPassword!123",
            first_name="B",
            last_name="Admin",
            role=User.Role.SYS_ADMIN,
            tenant=self.tenant_b,
        )

    def test_agents_commands_allowlist_rbac_isolation_and_no_key_leak(self):
        import json
        from datetime import timedelta
        from django.utils import timezone
        from detection.models import BlockCommand, EnforcementAgent, IPAllowlist

        agent_a = EnforcementAgent.objects.create(
            tenant=self.tenant_a,
            name="ca-gw-a",
            api_key_hash=EnforcementAgent.hash_key("raw-key-a-secret"),
            last_seen=timezone.now(),
            is_active=True,
        )
        agent_b = EnforcementAgent.objects.create(
            tenant=self.tenant_b,
            name="ca-gw-b",
            api_key_hash=EnforcementAgent.hash_key("raw-key-b-secret"),
            last_seen=timezone.now(),
            is_active=True,
        )
        BlockCommand.objects.create(
            tenant=self.tenant_a,
            agent=agent_a,
            ip="198.51.100.10",
            reason="DoS burst",
            expires_at=timezone.now() + timedelta(minutes=30),
            status=BlockCommand.Status.APPLIED,
        )
        BlockCommand.objects.create(
            tenant=self.tenant_b,
            agent=agent_b,
            ip="203.0.113.99",
            reason="Tenant B secret",
            expires_at=timezone.now() + timedelta(minutes=30),
            status=BlockCommand.Status.QUEUED,
        )
        allow_b = IPAllowlist.objects.create(
            tenant=self.tenant_b,
            ip_or_cidr="192.0.2.50",
            reason="Tenant B GW",
        )

        # ANALYST denied on all enforcement endpoints
        self.client.force_authenticate(user=self.analyst_a)
        for ep in ("agents", "commands", "allowlist"):
            self.assertEqual(self.client.get(f"/api/detection/enforcement/{ep}/").status_code, 403)

        # ORG_MANAGER A sees only tenant A rows and ZERO key hashes
        self.client.force_authenticate(user=self.manager_a)
        r_agents = self.client.get("/api/detection/enforcement/agents/")
        self.assertEqual(r_agents.status_code, 200)
        self.assertEqual([a["name"] for a in r_agents.data], ["ca-gw-a"])
        dumped = json.dumps(r_agents.data)
        self.assertNotIn("api_key", dumped)
        self.assertNotIn(agent_a.api_key_hash, dumped)

        r_cmds = self.client.get("/api/detection/enforcement/commands/")
        self.assertEqual(r_cmds.status_code, 200)
        self.assertEqual([c["ip"] for c in r_cmds.data], ["198.51.100.10"])

        # Allowlist validation, duplicate 409, create 201, cross-tenant delete 404, own delete 204
        r_bad = self.client.post(
            "/api/detection/enforcement/allowlist/",
            {"ip_or_cidr": "not-an-ip"},
            format="json",
        )
        self.assertEqual(r_bad.status_code, 400)

        r_add = self.client.post(
            "/api/detection/enforcement/allowlist/",
            {"ip_or_cidr": "203.0.113.0/24", "reason": "GST portal"},
            format="json",
        )
        self.assertEqual(r_add.status_code, 201)
        created_id = r_add.data["id"]

        r_dup = self.client.post(
            "/api/detection/enforcement/allowlist/",
            {"ip_or_cidr": "203.0.113.0/24"},
            format="json",
        )
        self.assertEqual(r_dup.status_code, 409)

        self.assertEqual(
            self.client.delete(f"/api/detection/enforcement/allowlist/{allow_b.id}/").status_code,
            404,
        )
        self.assertEqual(
            self.client.delete(f"/api/detection/enforcement/allowlist/{created_id}/").status_code,
            204,
        )
        self.assertEqual(IPAllowlist.objects.filter(tenant=self.tenant_a).count(), 0)
        self.assertTrue(IPAllowlist.objects.filter(id=allow_b.id).exists())


class AllowlistValidationAuditTask2Test(TestCase):
    """Task 2: CIDR prefix bounds (/16 IPv4, /48 IPv6, /0 rejected for all) & audit log entries."""

    def setUp(self):
        from rest_framework.test import APIClient

        self.client = APIClient()
        self.tenant = Tenant.objects.create(name="Allow Audit Org", slug="allow-audit")
        self.manager = User.objects.create_user(
            email="aa_mgr@test.local",
            password="StrongPassword!123",
            first_name="AA",
            last_name="Mgr",
            role=User.Role.ORG_MANAGER,
            tenant=self.tenant,
        )
        self.sysadmin = User.objects.create_user(
            email="aa_adm@test.local",
            password="StrongPassword!123",
            first_name="AA",
            last_name="Adm",
            role=User.Role.SYS_ADMIN,
            tenant=self.tenant,
        )

    def test_cidr_limits_universal_zero_rejection_and_audit_entries(self):
        import json

        url = "/api/detection/enforcement/allowlist/"

        # 0.0.0.0/0 and ::/0 rejected for BOTH ORG_MANAGER and SYS_ADMIN
        for actor in (self.manager, self.sysadmin):
            self.client.force_authenticate(user=actor)
            for wildcard in ("0.0.0.0/0", "::/0"):
                resp = self.client.post(url, {"ip_or_cidr": wildcard}, format="json")
                self.assertEqual(resp.status_code, 400)

        # ORG_MANAGER denied on prefixes shorter than /16 (IPv4) or /48 (IPv6)
        self.client.force_authenticate(user=self.manager)
        self.assertEqual(self.client.post(url, {"ip_or_cidr": "10.0.0.0/8"}, format="json").status_code, 403)
        self.assertEqual(self.client.post(url, {"ip_or_cidr": "2001:db8::/32"}, format="json").status_code, 403)

        # Exact /16 and /48 allowed for ORG_MANAGER and emit ALLOWLIST_ADD audit log
        with self.assertLogs("cybershield.audit", level="INFO") as cm_add:
            r_v4 = self.client.post(url, {"ip_or_cidr": "198.51.0.0/16", "reason": "Branch"}, format="json")
            r_v6 = self.client.post(url, {"ip_or_cidr": "2001:db8:abcd::/48", "reason": "IPv6 site"}, format="json")
        self.assertEqual(r_v4.status_code, 201)
        self.assertEqual(r_v6.status_code, 201)

        add_records = [json.loads(rec.getMessage()) for rec in cm_add.records]
        self.assertEqual(add_records[0]["action"], "ALLOWLIST_ADD")
        self.assertEqual(add_records[0]["user"], "aa_mgr@test.local")
        self.assertEqual(add_records[0]["range"], "198.51.0.0/16")
        self.assertIn("time", add_records[0])

        # Removal emits ALLOWLIST_REMOVE audit log
        with self.assertLogs("cybershield.audit", level="INFO") as cm_del:
            r_del = self.client.delete(f"{url}{r_v4.data['id']}/")
        self.assertEqual(r_del.status_code, 204)
        del_rec = json.loads(cm_del.records[0].getMessage())
        self.assertEqual(del_rec["action"], "ALLOWLIST_REMOVE")
        self.assertEqual(del_rec["user"], "aa_mgr@test.local")
        self.assertEqual(del_rec["range"], "198.51.0.0/16")
        self.assertIn("time", del_rec)

        # SYS_ADMIN CAN add shorter prefixes (/8 IPv4 and /32 IPv6)
        self.client.force_authenticate(user=self.sysadmin)
        self.assertEqual(self.client.post(url, {"ip_or_cidr": "10.0.0.0/8"}, format="json").status_code, 201)
        self.assertEqual(self.client.post(url, {"ip_or_cidr": "2001:db8::/32"}, format="json").status_code, 201)


class HuggingFacePackageTest(TestCase):
    """Step 3: verify huggingface/MANIFEST.json hashes and README headline metrics match results."""

    def test_manifest_hashes_and_readme_results_match(self):
        import hashlib
        import json
        from django.conf import settings

        repo_root = settings.BASE_DIR.parent
        hf_dir = repo_root / "huggingface"
        manifest = json.loads((hf_dir / "MANIFEST.json").read_text(encoding="utf-8"))

        for fname, info in manifest["artifacts"].items():
            target = repo_root / info["source_path"]
            self.assertTrue(target.exists(), f"Missing artifact for {fname}: {target}")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(digest, info["sha256"], f"SHA-256 mismatch for {fname}")

        readme_text = (hf_dir / "README.md").read_text(encoding="utf-8")
        results_md = (
            repo_root / "ml_pipeline" / "results" / "cascade_20261212T110316Z.md"
        ).read_text(encoding="utf-8")

        for headline in ("0.8495 +/- 0.0098", "70.1 +/- 38.3", "1114.5 +/- 3.1"):
            self.assertIn(headline, readme_text)
            self.assertIn(headline, results_md)
