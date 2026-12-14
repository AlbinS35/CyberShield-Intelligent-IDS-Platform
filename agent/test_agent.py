import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from agent.cybershield_agent import CyberShieldAgent


def _make_response(status_code: int = 200, payload: dict | None = None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload or {}
    resp.raise_for_status.return_value = None
    return resp


class OnPremAgentUnitTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {
            "api_base_url": "https://cybershield.example.com",
            "poll_interval_seconds": 10,
            "max_active_rules": 50,
            "iptables_bin": "iptables",
            "ip6tables_bin": "ip6tables",
            "chain": "INPUT",
            "allowlist": ["203.0.113.0/24"],
        }

    def test_dry_run_makes_zero_subprocess_calls(self):
        now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
        expires = (now + timedelta(minutes=30)).isoformat()

        session = MagicMock()
        session.get.return_value = _make_response(
            200,
            {
                "commands": [
                    {
                        "id": "cmd-dry-1",
                        "ip": "198.51.100.77",
                        "reason": "DoS flood",
                        "expires_at": expires,
                    }
                ]
            },
        )
        session.post.return_value = _make_response(200, {"status": "APPLIED"})

        agent = CyberShieldAgent(self.cfg, api_key="secret-test-key", enforce=False, session=session)
        with patch("agent.cybershield_agent.subprocess.run") as mock_subproc:
            stats = agent.run_once(now=now)
            mock_subproc.assert_not_called()
            # Dry-run validates and tracks without modifying iptables or claiming enforcement
            self.assertEqual(stats["dry_run"], 1)
            self.assertEqual(stats["applied"], 0)
            self.assertIn("cmd-dry-1", agent.active_rules)

            # Expiry in dry-run also cleans up without calling subprocess
            after = now + timedelta(minutes=31)
            session.get.return_value = _make_response(200, {"commands": []})
            stats_after = agent.run_once(now=after)
            mock_subproc.assert_not_called()
            self.assertEqual(stats_after["expired_removed"], 1)
            self.assertEqual(len(agent.active_rules), 0)

    def test_enforce_exact_iptables_args_expiry_and_refusals(self):
        now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
        expires = (now + timedelta(minutes=60)).isoformat()

        session = MagicMock()
        session.get.return_value = _make_response(
            200,
            {
                "commands": [
                    {
                        "id": "cmd-ok-1",
                        "ip": "198.51.100.90",
                        "reason": "BruteForce",
                        "expires_at": expires,
                    },
                    {
                        "id": "cmd-priv-2",
                        "ip": "192.168.1.25",
                        "reason": "Internal scan",
                        "expires_at": expires,
                    },
                    {
                        "id": "cmd-allow-3",
                        "ip": "203.0.113.15",
                        "reason": "Partner IP",
                        "expires_at": expires,
                    },
                ]
            },
        )
        session.post.return_value = _make_response(200, {})

        agent = CyberShieldAgent(self.cfg, api_key="secret-test-key", enforce=True, session=session)
        with patch("agent.cybershield_agent.subprocess.run") as mock_subproc:
            mock_subproc.return_value = subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            )
            stats = agent.run_once(now=now)

            self.assertEqual(stats["applied"], 1)
            self.assertEqual(stats["rejected"], 2)

            # Exact iptables insert argument list (shell=False)
            mock_subproc.assert_called_once_with(
                [
                    "iptables",
                    "-I",
                    "INPUT",
                    "-s",
                    "198.51.100.90",
                    "-m",
                    "comment",
                    "--comment",
                    "cybershield:cmd-ok-1",
                    "-j",
                    "DROP",
                ],
                shell=False,
                capture_output=True,
                text=True,
                timeout=10,
            )

            # Verify API status reports: 1 APPLIED, 2 REJECTED
            posted = [
                (call.args[0], call.kwargs["json"]["status"])
                for call in session.post.call_args_list
            ]
            self.assertIn(
                ("https://cybershield.example.com/api/agent/commands/cmd-ok-1/result/", "APPLIED"),
                posted,
            )
            self.assertIn(
                ("https://cybershield.example.com/api/agent/commands/cmd-priv-2/result/", "REJECTED"),
                posted,
            )
            self.assertIn(
                ("https://cybershield.example.com/api/agent/commands/cmd-allow-3/result/", "REJECTED"),
                posted,
            )

            # Advance past expires_at -> exact iptables -D cleanup + EXPIRED report
            mock_subproc.reset_mock()
            session.post.reset_mock()
            session.get.return_value = _make_response(200, {"commands": []})
            stats_exp = agent.run_once(now=now + timedelta(minutes=61))
            self.assertEqual(stats_exp["expired_removed"], 1)
            mock_subproc.assert_called_once_with(
                [
                    "iptables",
                    "-D",
                    "INPUT",
                    "-s",
                    "198.51.100.90",
                    "-m",
                    "comment",
                    "--comment",
                    "cybershield:cmd-ok-1",
                    "-j",
                    "DROP",
                ],
                shell=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(session.post.call_args_list[0].kwargs["json"]["status"], "EXPIRED")


if __name__ == "__main__":
    unittest.main()
