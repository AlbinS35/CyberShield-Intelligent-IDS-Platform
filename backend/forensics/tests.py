"""Tests for forensic case escalation, evidence bundle integrity, permissions, and comments."""

from unittest.mock import patch

from django.test import TestCase

from authentication.models import Tenant, User
from detection.models import Alert, IPBlocklist, MLInferenceLog, Playbook, PlaybookExecution
from forensics.models import CaseComment, ForensicCase
from forensics.services import compute_bundle_sha256, escalate_alert
from ingestion.models import NetworkEvent


class EscalateAlertServiceTest(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(name="Case Org", slug="case-org")
        self.analyst = User.objects.create_user(
            email="analyst_case@test.local",
            password="StrongPass!123",
            first_name="Alice",
            last_name="Analyst",
            role=User.Role.ANALYST,
            tenant=self.tenant,
        )
        self.investigator = User.objects.create_user(
            email="inv_case@test.local",
            password="StrongPass!123",
            first_name="Ivan",
            last_name="Investigator",
            role=User.Role.INVESTIGATOR,
            tenant=self.tenant,
        )
        self.eve = {
            "event_type": "alert",
            "proto": "TCP",
            "alert": {"signature": "ET DOS Test", "severity": 1},
            "flow": {
                "duration": 1.25,
                "pkts_toserver": 10,
                "pkts_toclient": 8,
                "bytes_toserver": 1200,
                "bytes_toclient": 3200,
            },
            "tcp": {"fin": False, "syn": True, "rst": False, "psh": True, "ack": True, "urg": False},
        }
        self.event = NetworkEvent.objects.create(
            tenant=self.tenant,
            source_ip="203.0.113.77",
            destination_ip="10.0.0.5",
            protocol=NetworkEvent.Protocol.TCP,
            event_source=NetworkEvent.Source.SURICATA,
            raw_data=self.eve,
            ml_classification="DOS_DDOS",
            ml_confidence=0.94,
            log_hash="a" * 64,
            chain_seq=1,
        )
        self.inf_log = MLInferenceLog.objects.create(
            network_event=self.event,
            input_features={
                "flow_duration": 1250000.0,
                "fwd_packets": 10.0,
                "bwd_packets": 8.0,
                "src_bytes": 1200.0,
                "dst_bytes": 3200.0,
                "fwd_pkt_len_mean": 120.0,
                "bwd_pkt_len_mean": 400.0,
                "flow_bytes_s": 3520.0,
                "flow_packets_s": 14.4,
                "fin_flag_count": 0.0,
                "syn_flag_count": 1.0,
                "rst_flag_count": 0.0,
                "psh_flag_count": 1.0,
                "ack_flag_count": 1.0,
                "urg_flag_count": 0.0,
                "down_up_ratio": 0.8,
            },
            prediction="DOS_DDOS",
            confidence=0.94,
            model_version="v3.0-suricata16",
            inference_time_ms=6.0,
            dataset_source="CIC-IDS2017",
        )
        self.alert = Alert.objects.create(
            tenant=self.tenant,
            network_event=self.event,
            title="ET DOS Test Alert",
            description="Repeated flood",
            severity=Alert.Severity.CRITICAL,
            attack_type=Alert.AttackType.DOS_DDOS,
            source_ip="203.0.113.77",
            destination_ip="10.0.0.5",
            ml_confidence=0.94,
        )
        IPBlocklist.objects.create(
            tenant=self.tenant,
            ip_address="203.0.113.77",
            reason="Auto-contained",
            blocked_by=self.analyst,
        )
        pb = Playbook.objects.create(
            tenant=self.tenant,
            name="Contain Flood",
            trigger_mode=Playbook.TriggerMode.AUTO,
            trigger_severity=Alert.Severity.CRITICAL,
            commands=["echo DROP {ip}"],
        )
        PlaybookExecution.objects.create(
            playbook=pb,
            alert=self.alert,
            target_ip="203.0.113.77",
            status=PlaybookExecution.ExecStatus.SIMULATED,
        )

    def test_escalate_alert_idempotent_bundle_hash_and_ws_failure_safe(self):
        with patch("channels.layers.get_channel_layer", side_effect=RuntimeError("ws down")):
            case1 = escalate_alert(self.alert, self.analyst, assigned_to=self.investigator)
            case2 = escalate_alert(self.alert, self.analyst)

        self.assertEqual(case1.id, case2.id)
        self.assertEqual(ForensicCase.objects.filter(alert=self.alert).count(), 1)
        self.assertEqual(case1.status, ForensicCase.Status.OPEN)
        self.assertEqual(case1.escalated_by_id, self.analyst.id)
        self.assertEqual(case1.assigned_to_id, self.investigator.id)

        bundle = case1.evidence_bundle
        self.assertEqual(bundle["suricata_eve_json"], self.eve)
        self.assertIsInstance(bundle["shap_attributions"], list)
        self.assertGreater(len(bundle["shap_attributions"]), 0)
        self.assertEqual(len(bundle["containment_logs"]["ip_blocks"]), 1)
        self.assertEqual(len(bundle["containment_logs"]["playbook_executions"]), 1)
        self.assertGreaterEqual(len(bundle["timeline"]), 2)
        self.assertEqual(case1.bundle_sha256, compute_bundle_sha256(bundle))
        self.assertEqual(len(case1.bundle_sha256), 64)

        c = CaseComment.objects.create(case=case1, author=self.analyst, body="Initial handoff note.")
        self.assertEqual(case1.comments.count(), 1)
        self.assertEqual(c.body, "Initial handoff note.")
