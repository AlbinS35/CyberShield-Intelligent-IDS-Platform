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
        self.assertEqual(bundle["shap_status"], "available")
        self.assertIsInstance(bundle["shap_attributions"], list)
        self.assertGreater(len(bundle["shap_attributions"]), 0)
        self.assertEqual(len(bundle["containment_logs"]["ip_blocks"]), 1)
        self.assertEqual(len(bundle["containment_logs"]["playbook_executions"]), 1)
        self.assertGreaterEqual(len(bundle["timeline"]), 2)
        self.assertEqual(case1.bundle_sha256, compute_bundle_sha256(bundle))
        self.assertEqual(len(case1.bundle_sha256), 64)

        # Hash stability for identical alert input
        from forensics.services import build_evidence_bundle
        b1 = build_evidence_bundle(self.alert)
        b2 = build_evidence_bundle(self.alert)
        self.assertEqual(compute_bundle_sha256(b1), compute_bundle_sha256(b2))

        c = CaseComment.objects.create(case=case1, author=self.analyst, body="Initial handoff note.")
        self.assertEqual(case1.comments.count(), 1)
        self.assertEqual(c.body, "Initial handoff note.")


class CaseEscalationAPITest(TestCase):
    def setUp(self):
        from datetime import timedelta
        from django.utils import timezone

        self.tenant_a = Tenant.objects.create(name="Org Alpha", slug="org-alpha")
        self.tenant_b = Tenant.objects.create(name="Org Beta", slug="org-beta")

        self.analyst_a = User.objects.create_user(
            email="analyst_a@alpha.local", password="StrongPass!123",
            first_name="Alice", last_name="A", role=User.Role.ANALYST, tenant=self.tenant_a,
        )
        self.investigator_a = User.objects.create_user(
            email="inv_a@alpha.local", password="StrongPass!123",
            first_name="Ivan", last_name="A", role=User.Role.INVESTIGATOR, tenant=self.tenant_a,
        )
        self.sysadmin_a = User.objects.create_user(
            email="admin_a@alpha.local", password="StrongPass!123",
            first_name="Sys", last_name="A", role=User.Role.SYS_ADMIN, tenant=self.tenant_a,
        )
        self.manager_a = User.objects.create_user(
            email="mgr_a@alpha.local", password="StrongPass!123",
            first_name="Mgr", last_name="A", role=User.Role.ORG_MANAGER, tenant=self.tenant_a,
        )
        self.analyst_b = User.objects.create_user(
            email="analyst_b@beta.local", password="StrongPass!123",
            first_name="Bob", last_name="B", role=User.Role.ANALYST, tenant=self.tenant_b,
        )
        self.investigator_b = User.objects.create_user(
            email="inv_b@beta.local", password="StrongPass!123",
            first_name="Ivy", last_name="B", role=User.Role.INVESTIGATOR, tenant=self.tenant_b,
        )

        self.eve = {"event_type": "alert", "proto": "TCP", "alert": {"signature": "ET SCAN Nmap", "severity": 2}}
        self.ev_a = NetworkEvent.objects.create(
            tenant=self.tenant_a, source_ip="198.51.100.42", destination_ip="10.0.1.9",
            protocol=NetworkEvent.Protocol.TCP, event_source=NetworkEvent.Source.SURICATA,
            raw_data=self.eve, ml_classification="DOS_DDOS", ml_confidence=0.91, log_hash="b" * 64,
        )
        # Old out-of-window event (>48h prior) must be excluded from bounded timeline
        old_ev = NetworkEvent.objects.create(
            tenant=self.tenant_a, source_ip="198.51.100.42", destination_ip="10.0.1.9",
            protocol=NetworkEvent.Protocol.TCP, event_source=NetworkEvent.Source.SURICATA,
            raw_data={"old": True}, log_hash="c" * 64,
        )
        NetworkEvent.objects.filter(pk=old_ev.pk).update(
            event_timestamp=timezone.now() - timedelta(days=5)
        )
        self.old_ev_id = str(old_ev.id)

        self.alert_a = Alert.objects.create(
            tenant=self.tenant_a, network_event=self.ev_a, title="DOS Flood A",
            description="High volume attack", severity=Alert.Severity.HIGH,
            attack_type=Alert.AttackType.DOS_DDOS, source_ip="198.51.100.42",
            destination_ip="10.0.1.9", ml_confidence=0.91,
        )
        self.alert_no_shap = Alert.objects.create(
            tenant=self.tenant_a, title="Unscored Alert A", severity=Alert.Severity.MEDIUM,
            attack_type=Alert.AttackType.UNSCORED, source_ip="198.51.100.43",
        )

    def test_escalate_permission_matrix_and_tenant_isolation(self):
        from rest_framework.test import APIClient

        url = f"/api/alerts/{self.alert_a.id}/escalate/"
        anon = APIClient()
        self.assertEqual(anon.post(url, {}, format="json").status_code, 401)

        inv = APIClient()
        inv.force_authenticate(user=self.investigator_a)
        self.assertEqual(inv.post(url, {}, format="json").status_code, 403)

        # Cross-tenant analyst cannot escalate tenant A's alert
        cross = APIClient()
        cross.force_authenticate(user=self.analyst_b)
        self.assertEqual(cross.post(url, {}, format="json").status_code, 404)

        # SYS_ADMIN and ORG_MANAGER ("ANALYST or above") can escalate
        for role_user in (self.sysadmin_a, self.manager_a):
            c = APIClient()
            c.force_authenticate(user=role_user)
            r = c.post(url, {}, format="json")
            self.assertIn(r.status_code, (200, 201))

    def test_idempotency_bundle_contents_hash_stability_comments_and_ws(self):
        from unittest.mock import AsyncMock, MagicMock
        from rest_framework.test import APIClient

        client_a = APIClient()
        client_a.force_authenticate(user=self.analyst_a)
        url = f"/api/alerts/{self.alert_a.id}/escalate/"

        # Mock working channel layer to verify group notifications
        fake_layer = MagicMock()
        fake_layer.group_send = AsyncMock()
        with patch("channels.layers.get_channel_layer", return_value=fake_layer):
            r1 = client_a.post(url, {"assigned_to": str(self.investigator_a.id)}, format="json")
            self.assertEqual(r1.status_code, 201)
            self.assertGreaterEqual(fake_layer.group_send.await_count, 1)
            grp, msg = fake_layer.group_send.await_args.args
            self.assertEqual(grp, f"alerts_{self.tenant_a.id}")
            self.assertEqual(msg["type"], "case.created")

        # Repeat escalation with WS failing -> idempotent 200, same case ID, no crash
        with patch("channels.layers.get_channel_layer", side_effect=RuntimeError("ws down")):
            r2 = client_a.post(url, {}, format="json")
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r1.data["id"], r2.data["id"])
        self.assertEqual(ForensicCase.objects.filter(alert=self.alert_a).count(), 1)

        case_id = r1.data["id"]
        bundle = r1.data["evidence_bundle"]
        self.assertEqual(bundle["suricata_eve_json"], self.eve)
        self.assertEqual(bundle["shap_attributions"], [])  # no MLInferenceLog -> [] (no mock)
        self.assertNotIn(self.old_ev_id, [item["id"] for item in bundle["timeline"]])
        self.assertEqual(r1.data["bundle_sha256"], compute_bundle_sha256(bundle))

        # Tampering bundle breaks SHA-256 verification
        tampered = dict(bundle, alert=dict(bundle["alert"], severity="LOW"))
        self.assertNotEqual(r1.data["bundle_sha256"], compute_bundle_sha256(tampered))

        # Unscored alert without network_event also escalates cleanly with explicit unavailable marker
        r_no_shap = client_a.post(f"/api/alerts/{self.alert_no_shap.id}/escalate/", {}, format="json")
        self.assertEqual(r_no_shap.status_code, 201)
        self.assertEqual(r_no_shap.data["evidence_bundle"]["shap_status"], "unavailable")
        self.assertEqual(r_no_shap.data["evidence_bundle"]["shap_attributions"], [])

        # Case detail & comments permission matrix + two-way thread
        detail_url = f"/api/forensics/cases/{case_id}/"
        comments_url = f"/api/forensics/cases/{case_id}/comments/"

        # Tenant B analyst/investigator blocked (404)
        for user_b in (self.analyst_b, self.investigator_b):
            cb = APIClient()
            cb.force_authenticate(user=user_b)
            self.assertEqual(cb.get(detail_url).status_code, 404)
            self.assertEqual(cb.get(comments_url).status_code, 404)
            self.assertEqual(cb.post(comments_url, {"body": "nope"}, format="json").status_code, 404)

        # SYS_ADMIN & ORG_MANAGER of same tenant cannot read/post comments (403)
        for non_ci in (self.sysadmin_a, self.manager_a):
            c_other = APIClient()
            c_other.force_authenticate(user=non_ci)
            self.assertEqual(c_other.get(comments_url).status_code, 403)
            self.assertEqual(c_other.post(comments_url, {"body": "blocked"}, format="json").status_code, 403)

        # Analyst posts comment (with WS failure!) & Investigator replies -> two-way thread
        with patch("channels.layers.get_channel_layer", side_effect=TimeoutError("ws timeout")):
            c1 = client_a.post(comments_url, {"body": "Captured flood packets."}, format="json")
        self.assertEqual(c1.status_code, 201)

        inv_a = APIClient()
        inv_a.force_authenticate(user=self.investigator_a)
        self.assertEqual(inv_a.get(detail_url).status_code, 200)
        with patch("channels.layers.get_channel_layer", return_value=fake_layer):
            c2 = inv_a.post(comments_url, {"body": "Confirmed SYN flood in timeline."}, format="json")
        self.assertEqual(c2.status_code, 201)
        self.assertEqual(fake_layer.group_send.await_args.args[1]["type"], "case.comment")

        thread = inv_a.get(comments_url)
        self.assertEqual(thread.status_code, 200)
        self.assertEqual([item["body"] for item in thread.data], [
            "Captured flood packets.",
            "Confirmed SYN flood in timeline.",
        ])
        self.assertEqual([item["author_role"] for item in thread.data], ["ANALYST", "INVESTIGATOR"])


class MerkleBatchSealingTest(TestCase):
    def setUp(self):
        self.t1 = Tenant.objects.create(name="Merkle Org 1", slug="merkle-org-1")
        self.t2 = Tenant.objects.create(name="Merkle Org 2", slug="merkle-org-2")

    def test_seal_merkle_batches_ordered_incremental_idempotent_and_skips_empty(self):
        from io import StringIO
        from django.core.management import call_command
        from forensics.merkle import build_tree
        from forensics.models import MerkleBatch
        from forensics.tasks import seal_merkle_batches

        # Two sealed events + one unsealed event on t1; none on t2
        e1 = NetworkEvent.objects.create(
            tenant=self.t1, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"n": 1}, log_hash="1" * 64, chain_seq=1,
        )
        e2 = NetworkEvent.objects.create(
            tenant=self.t1, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"n": 2}, log_hash="2" * 64, chain_seq=2,
        )
        NetworkEvent.objects.create(
            tenant=self.t1, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"n": "unsealed"}, log_hash="", chain_seq=None,
        )

        out = StringIO()
        call_command("seal_merkle_batches", stdout=out)
        self.assertIn("sealed batch #1", out.getvalue())

        batches = list(MerkleBatch.objects.filter(tenant=self.t1))
        self.assertEqual(len(batches), 1)
        self.assertEqual(MerkleBatch.objects.filter(tenant=self.t2).count(), 0)
        b1 = batches[0]
        self.assertEqual((b1.batch_seq, b1.first_chain_seq, b1.last_chain_seq, b1.leaf_count), (1, 1, 2, 2))
        self.assertEqual(b1.root_hex, build_tree([e1.log_hash, e2.log_hash]).root)

        # Idempotent: repeat call with no new leaves creates nothing
        res_empty = seal_merkle_batches()
        self.assertEqual(res_empty, [])
        self.assertEqual(MerkleBatch.objects.filter(tenant=self.t1).count(), 1)

        # Add a third sealed event -> batch #2 covers only chain_seq 3..3
        e3 = NetworkEvent.objects.create(
            tenant=self.t1, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"n": 3}, log_hash="3" * 64, chain_seq=3,
        )
        res2 = seal_merkle_batches(tenant_id=self.t1.slug)
        self.assertEqual(len(res2), 1)
        b2 = MerkleBatch.objects.get(tenant=self.t1, batch_seq=2)
        self.assertEqual((b2.first_chain_seq, b2.last_chain_seq, b2.leaf_count), (3, 3, 1))
        self.assertEqual(b2.root_hex, build_tree([e3.log_hash]).root)

    def test_seal_merkle_batches_stops_at_first_chain_seq_gap(self):
        from forensics.models import MerkleBatch
        from forensics.services import seal_tenant_merkle_batch

        NetworkEvent.objects.create(
            tenant=self.t2, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"n": 1}, log_hash="1" * 64, chain_seq=1,
        )
        NetworkEvent.objects.create(
            tenant=self.t2, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"n": 2}, log_hash="2" * 64, chain_seq=2,
        )
        # Gap at chain_seq=3; seq=4 already exists
        NetworkEvent.objects.create(
            tenant=self.t2, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"n": 4}, log_hash="4" * 64, chain_seq=4,
        )

        b1 = seal_tenant_merkle_batch(self.t2.id)
        self.assertIsNotNone(b1)
        self.assertEqual((b1.first_chain_seq, b1.last_chain_seq, b1.leaf_count), (1, 2, 2))

        # Subsequent call stops immediately at missing seq=3 and returns None
        self.assertIsNone(seal_tenant_merkle_batch(self.t2.id))

        # Backfilling seq=3 unblocks contiguous batching of 3..4
        NetworkEvent.objects.create(
            tenant=self.t2, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"n": 3}, log_hash="3" * 64, chain_seq=3,
        )
        b2 = seal_tenant_merkle_batch(self.t2.id)
        self.assertIsNotNone(b2)
        self.assertEqual((b2.first_chain_seq, b2.last_chain_seq, b2.leaf_count), (3, 4, 2))
        self.assertEqual(MerkleBatch.objects.filter(tenant=self.t2).count(), 2)


class MerkleAnchoringTest(TestCase):
    def setUp(self):
        self.tenant = Tenant.objects.create(name="Anchor Org", slug="anchor-org")
        NetworkEvent.objects.create(
            tenant=self.tenant, source_ip="10.0.0.10", destination_ip="10.0.0.11",
            raw_data={"n": 1}, log_hash="a" * 64, chain_seq=1,
        )

    def test_null_anchorer_default_and_opentimestamps_mocked_success_and_retry(self):
        import base64
        import hashlib
        import json
        import requests
        from unittest.mock import MagicMock
        from django.test import override_settings
        from forensics.anchoring import (
            OTS_BITCOIN_ATTESTATION_TAG,
            OTS_PENDING_ATTESTATION_TAG,
            NullAnchorer,
            OpenTimestampsAnchorer,
            get_anchorer,
            parse_ots_header,
        )
        from forensics.models import MerkleBatch
        from forensics.services import retry_pending_anchors, seal_tenant_merkle_batch, upgrade_pending_batches

        self.assertIsInstance(get_anchorer(), NullAnchorer)
        b_local = seal_tenant_merkle_batch(self.tenant.id)
        self.assertEqual(b_local.anchor_type, "none")
        self.assertEqual(b_local.anchor_status, MerkleBatch.AnchorStatus.LOCAL)
        self.assertEqual(b_local.anchor_proof, "")

        # Minimal realistic calendar fragment: OpAppend(\xaa) + OpSHA256 + PendingAttestation(uri)
        cal_uri = b"https://a.pool.opentimestamps.org"
        pending_payload = bytes([len(cal_uri)]) + cal_uri
        fragment = (
            b"\xf0\x01\xaa\x08\x00"
            + OTS_PENDING_ATTESTATION_TAG
            + bytes([len(pending_payload)])
            + pending_payload
        )
        btc_att_fragment = b"\x00" + OTS_BITCOIN_ATTESTATION_TAG + b"\x03\xa0\x8d\x0c"

        # Add event 2 & switch to opentimestamps -> network timeout falls back safely to PENDING
        NetworkEvent.objects.create(
            tenant=self.tenant, source_ip="10.0.0.10", destination_ip="10.0.0.11",
            raw_data={"n": 2}, log_hash="b" * 64, chain_seq=2,
        )
        with override_settings(MERKLE_ANCHOR="opentimestamps"):
            self.assertIsInstance(get_anchorer(), OpenTimestampsAnchorer)
            with patch("forensics.anchoring.requests.post", side_effect=requests.Timeout("timed out")):
                b_pending = seal_tenant_merkle_batch(self.tenant.id)
            self.assertEqual(b_pending.anchor_type, "opentimestamps")
            self.assertEqual(b_pending.anchor_status, MerkleBatch.AnchorStatus.PENDING)
            self.assertEqual(b_pending.anchor_proof, "")

            # Retry with mocked HTTP 200 stores valid .ots header + digest + fragment
            fake_resp = MagicMock(status_code=200, content=fragment)
            with patch("forensics.anchoring.requests.post", return_value=fake_resp) as mock_post:
                retried = retry_pending_anchors(tenant_filter=self.tenant.slug)
            self.assertEqual(retried, 1)
            self.assertEqual(mock_post.call_args.kwargs["data"], bytes.fromhex(b_pending.root_hex))
            b_pending.refresh_from_db()
            self.assertEqual(b_pending.anchor_status, MerkleBatch.AnchorStatus.PENDING)
            decoded = json.loads(b_pending.anchor_proof)
            ots_bytes = base64.b64decode(decoded["ots_b64"])
            parsed_digest, parsed_frag = parse_ots_header(ots_bytes)
            self.assertEqual(parsed_digest, bytes.fromhex(b_pending.root_hex))
            self.assertEqual(parsed_frag, fragment)

            expected_commitment = hashlib.sha256(parsed_digest + b"\xaa").hexdigest()

            # Upgrade still pending when calendar returns 404
            with patch("forensics.anchoring.requests.get", return_value=MagicMock(status_code=404, content=b"")):
                self.assertEqual(upgrade_pending_batches(tenant_filter=self.tenant.slug), 0)
            b_pending.refresh_from_db()
            self.assertEqual(b_pending.anchor_status, MerkleBatch.AnchorStatus.PENDING)

            # Upgrade transitions to CONFIRMED once Bitcoin attestation returns 200
            with patch(
                "forensics.anchoring.requests.get",
                return_value=MagicMock(status_code=200, content=btc_att_fragment),
            ) as mock_get:
                upgraded = upgrade_pending_batches(tenant_filter=self.tenant.slug)
            self.assertEqual(upgraded, 1)
            self.assertIn(expected_commitment, mock_get.call_args.args[0])
            b_pending.refresh_from_db()
            self.assertEqual(b_pending.anchor_status, MerkleBatch.AnchorStatus.CONFIRMED)
            up_ots = base64.b64decode(json.loads(b_pending.anchor_proof)["ots_b64"])
            self.assertIn(OTS_BITCOIN_ATTESTATION_TAG, up_ots)


class MerkleProofAPITest(TestCase):
    def setUp(self):
        self.tenant_a = Tenant.objects.create(name="Proof Org A", slug="proof-org-a")
        self.tenant_b = Tenant.objects.create(name="Proof Org B", slug="proof-org-b")
        self.analyst_a = User.objects.create_user(
            email="p_analyst_a@test.local", password="StrongPass!123",
            first_name="A", last_name="A", role=User.Role.ANALYST, tenant=self.tenant_a,
        )
        self.analyst_b = User.objects.create_user(
            email="p_analyst_b@test.local", password="StrongPass!123",
            first_name="B", last_name="B", role=User.Role.ANALYST, tenant=self.tenant_b,
        )
        self.e1 = NetworkEvent.objects.create(
            tenant=self.tenant_a, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"seq": 1}, log_hash="1" * 64, chain_seq=1,
        )
        self.e2 = NetworkEvent.objects.create(
            tenant=self.tenant_a, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"seq": 2}, log_hash="2" * 64, chain_seq=2,
        )
        self.e3 = NetworkEvent.objects.create(
            tenant=self.tenant_a, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"seq": 3}, log_hash="3" * 64, chain_seq=3,
        )
        self.unbatched = NetworkEvent.objects.create(
            tenant=self.tenant_a, source_ip="10.0.0.1", destination_ip="10.0.0.2",
            raw_data={"seq": 4}, log_hash="4" * 64, chain_seq=None,
        )
        from forensics.services import seal_tenant_merkle_batch
        self.batch = seal_tenant_merkle_batch(self.tenant_a.id)

    def test_event_merkle_proof_and_verify_proof_tenant_isolated(self):
        import json
        from rest_framework.test import APIClient

        proof_url = f"/api/forensics/events/{self.e2.id}/merkle-proof/"
        verify_url = "/api/forensics/verify-proof/"

        # Unauthenticated rejected
        self.assertEqual(APIClient().get(proof_url).status_code, 401)
        self.assertEqual(APIClient().get(verify_url).status_code, 401)

        # Cross-tenant user blocked (404)
        client_b = APIClient()
        client_b.force_authenticate(user=self.analyst_b)
        self.assertEqual(client_b.get(proof_url).status_code, 404)
        self.assertEqual(client_b.get(verify_url, {"batch_id": str(self.batch.id)}).status_code, 404)

        # Same-tenant analyst gets proof + verifies it
        client_a = APIClient()
        client_a.force_authenticate(user=self.analyst_a)
        resp = client_a.get(proof_url)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.data["leaf"], self.e2.log_hash)
        self.assertEqual(resp.data["root"], self.batch.root_hex)
        self.assertEqual(resp.data["anchor_status"], "LOCAL")
        self.assertEqual(resp.data["batch"]["batch_seq"], 1)

        vr = client_a.get(verify_url, {
            "leaf": resp.data["leaf"],
            "root": resp.data["root"],
            "proof": json.dumps(resp.data["proof"]),
        })
        self.assertEqual(vr.status_code, 200)
        self.assertTrue(vr.data["verified"])
        self.assertTrue(vr.data["tenant_batch_found"])

        # Tampered leaf fails verification
        vr_bad = client_a.get(verify_url, {
            "leaf": "f" * 64,
            "root": resp.data["root"],
            "proof": json.dumps(resp.data["proof"]),
        })
        self.assertEqual(vr_bad.status_code, 200)
        self.assertFalse(vr_bad.data["verified"])

        # Unbatched event returns 404
        self.assertEqual(
            client_a.get(f"/api/forensics/events/{self.unbatched.id}/merkle-proof/").status_code,
            404,
        )


class SealSchedulerTask3Test(TestCase):
    """Tasks 1-3: seal_due_batches thresholds, idempotency, gap guard, isolation, and CRON_SECRET endpoint."""

    def setUp(self):
        from django.core.cache import cache

        cache.clear()
        self.t1 = Tenant.objects.create(name="Sched Org 1", slug="sched-org-1")
        self.t2 = Tenant.objects.create(name="Sched Org 2", slug="sched-org-2")

    @staticmethod
    def _make_chained(tenant, seqs, prefix="a"):
        rows = []
        for s in seqs:
            ev = NetworkEvent.objects.create(
                tenant=tenant,
                source_ip="10.0.0.1",
                destination_ip="10.0.0.2",
                raw_data={"secret_marker": f"evt-{prefix}-{s}"},
                log_hash=f"{prefix}{s:063x}"[:64],
                chain_seq=s,
            )
            rows.append(ev)
        return rows

    def test_count_threshold_below_above_idempotent_and_counts_only_output(self):
        from io import StringIO
        from django.core.management import call_command
        from forensics.models import MerkleBatch

        # 5 fresh events (< 10 threshold, < 60 min): nothing sealed
        self._make_chained(self.t1, range(1, 6), prefix="1")
        out_low = StringIO()
        call_command("seal_due_batches", stdout=out_low)
        self.assertEqual(MerkleBatch.objects.filter(tenant=self.t1).count(), 0)
        self.assertIn("batches_sealed=0", out_low.getvalue())
        self.assertNotIn("secret_marker", out_low.getvalue())

        # Add 5 more (10 total >= 10 threshold): seals 1 batch
        self._make_chained(self.t1, range(6, 11), prefix="1")
        out_seal = StringIO()
        call_command("seal_due_batches", stdout=out_seal)
        self.assertEqual(MerkleBatch.objects.filter(tenant=self.t1).count(), 1)
        b = MerkleBatch.objects.get(tenant=self.t1)
        self.assertEqual((b.first_chain_seq, b.last_chain_seq, b.leaf_count), (1, 10, 10))
        self.assertIn("batches_sealed=1", out_seal.getvalue())
        self.assertNotIn("secret_marker", out_seal.getvalue())

        # Idempotent immediate second run seals nothing new
        out_idem = StringIO()
        call_command("seal_due_batches", stdout=out_idem)
        self.assertEqual(MerkleBatch.objects.filter(tenant=self.t1).count(), 1)
        self.assertIn("batches_sealed=0", out_idem.getvalue())

    def test_age_threshold_seals_and_upgrades_with_mocked_anchorer(self):
        from datetime import timedelta
        from io import StringIO
        from unittest.mock import MagicMock, patch
        from django.core.management import call_command
        from django.utils import timezone
        from forensics.anchoring import AnchorResult
        from forensics.models import MerkleBatch

        ev = self._make_chained(self.t1, [1, 2], prefix="2")
        NetworkEvent.objects.filter(id__in=[e.id for e in ev]).update(
            ingested_at=timezone.now() - timedelta(minutes=90)
        )

        mock_anchorer = MagicMock()
        mock_anchorer.anchor_type = "opentimestamps"
        mock_anchorer.anchor.return_value = AnchorResult(
            anchor_type="opentimestamps",
            anchor_status="PENDING",
            anchor_proof='{"calendar":"mock","ots_b64":"AA=="}',
        )
        mock_anchorer.upgrade.side_effect = [
            None,
            AnchorResult(
                anchor_type="opentimestamps",
                anchor_status="CONFIRMED",
                anchor_proof='{"calendar":"mock","ots_b64":"AQ=="}',
            ),
        ]

        with patch("forensics.services.get_anchorer", return_value=mock_anchorer):
            out1 = StringIO()
            call_command("seal_due_batches", stdout=out1)
            self.assertIn("batches_sealed=1", out1.getvalue())
            self.assertIn("batches_upgraded=0", out1.getvalue())
            batch = MerkleBatch.objects.get(tenant=self.t1)
            self.assertEqual(batch.leaf_count, 2)
            self.assertEqual(batch.anchor_status, MerkleBatch.AnchorStatus.PENDING)

            out2 = StringIO()
            call_command("seal_due_batches", stdout=out2)
            self.assertIn("batches_sealed=0", out2.getvalue())
            self.assertIn("batches_upgraded=1", out2.getvalue())
            batch.refresh_from_db()
            self.assertEqual(batch.anchor_status, MerkleBatch.AnchorStatus.CONFIRMED)

    def test_gap_guard_and_tenant_isolation(self):
        from forensics.models import MerkleBatch
        from forensics.services import seal_due_batches

        # t1 has gap at seq=1 (events 2..13 -> >= 10 events but missing seq=1); t2 has valid 1..11
        self._make_chained(self.t1, range(2, 14), prefix="3")
        t2_events = self._make_chained(self.t2, range(1, 12), prefix="4")

        counts = seal_due_batches()
        self.assertEqual(counts["batches_sealed"], 1)
        self.assertEqual(MerkleBatch.objects.filter(tenant=self.t1).count(), 0)
        b2 = MerkleBatch.objects.get(tenant=self.t2)
        self.assertEqual((b2.first_chain_seq, b2.last_chain_seq, b2.leaf_count), (1, len(t2_events), 11))

    def test_http_cron_endpoint_auth_throttle_and_counts_only(self):
        import os
        from unittest.mock import patch
        from rest_framework.test import APIClient

        client = APIClient()
        url = "/api/forensics/merkle/seal-due/"
        self._make_chained(self.t1, range(1, 11), prefix="5")

        # 1. CRON_SECRET unset -> 404
        clean_env = {k: v for k, v in os.environ.items() if k != "CRON_SECRET"}
        with patch.dict(os.environ, clean_env, clear=True):
            self.assertEqual(client.post(url).status_code, 404)

        # 2. CRON_SECRET set -> wrong/missing header returns 403 without leaking value
        cron_val = "TestCronSecret!XYZ"
        with patch.dict(os.environ, {"CRON_SECRET": cron_val}):
            r_missing = client.post(url)
            self.assertEqual(r_missing.status_code, 403)
            self.assertNotIn(cron_val, str(r_missing.data))

            r_wrong = client.post(url, HTTP_X_CRON_SECRET="wrong-secret")
            self.assertEqual(r_wrong.status_code, 403)
            self.assertNotIn(cron_val, str(r_wrong.data))

            # 3. Valid X-Cron-Secret -> 200 with strictly count keys
            r_ok = client.post(url, HTTP_X_CRON_SECRET=cron_val)
            self.assertEqual(r_ok.status_code, 200)
            self.assertEqual(
                set(r_ok.data.keys()),
                {"tenants_checked", "batches_sealed", "batches_upgraded", "errors"},
            )
            self.assertEqual(r_ok.data["batches_sealed"], 1)

            # 4. Immediate repeat within 60s -> 429
            r_429 = client.post(url, HTTP_X_CRON_SECRET=cron_val)
            self.assertEqual(r_429.status_code, 429)

            # 5. Atomic cache.add contention: loser gets 429 without invoking seal_due_batches;
            #    error releases lock so subsequent call can proceed.
            from django.core.cache import cache

            cache.delete("cybershield:merkle:seal_due:throttle")
            with patch(
                "forensics.services.seal_due_batches",
                return_value={"tenants_checked": 0, "batches_sealed": 0, "batches_upgraded": 0, "errors": 0},
            ) as mock_seal, patch.object(cache, "add", side_effect=[True, False]) as mock_add:
                self.assertEqual(client.post(url, HTTP_X_CRON_SECRET=cron_val).status_code, 200)
                self.assertEqual(client.post(url, HTTP_X_CRON_SECRET=cron_val).status_code, 429)
                self.assertEqual(mock_seal.call_count, 1)
                self.assertEqual(mock_add.call_count, 2)

            cache.delete("cybershield:merkle:seal_due:throttle")
            with patch("forensics.services.seal_due_batches", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    client.post(url, HTTP_X_CRON_SECRET=cron_val)
            self.assertIsNone(cache.get("cybershield:merkle:seal_due:throttle"))
