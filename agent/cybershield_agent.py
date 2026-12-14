#!/usr/bin/env python3
"""
CyberShield On-Prem Linux Enforcement Agent (Pull Model).

Polls CyberShield over HTTPS using X-Agent-Key (from environment variable),
validates target IPs locally against safety rules + local allowlist, and applies
time-limited iptables DROP rules using argument lists (never shell=True).

Defaults to --dry-run (no firewall changes). Pass --enforce on Linux gateways
only when real packet blocking is intended.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

logger = logging.getLogger("cybershield.agent")

RFC1918_V4_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
RFC4193_V6_ULA = ipaddress.IPv6Network("fc00::/7")
CHAIN_RE = re.compile(r"^[A-Z0-9_-]{1,32}$")


def parse_iso_utc(value: str) -> datetime:
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_allowlist(entries: List[str]) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in entries or []:
        s = str(raw).strip()
        if not s:
            continue
        nets.append(ipaddress.ip_network(s, strict=False))
    return nets


def validate_block_ip(
    raw_ip: str,
    allowlist_nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> Tuple[bool, Optional[ipaddress.IPv4Address | ipaddress.IPv6Address], str]:
    """Validate IP locally before constructing any firewall command."""
    try:
        ip_obj = ipaddress.ip_address(str(raw_ip or "").strip())
    except ValueError:
        return False, None, f"Invalid IP syntax '{raw_ip}'"

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj.is_unspecified:
        return False, None, f"Refused unspecified IP {ip_obj}"
    if ip_obj.is_loopback:
        return False, None, f"Refused loopback IP {ip_obj}"
    if ip_obj.is_link_local:
        return False, None, f"Refused link-local IP {ip_obj}"
    if ip_obj.is_multicast:
        return False, None, f"Refused multicast IP {ip_obj}"
    if ip_obj.is_reserved:
        return False, None, f"Refused reserved IP {ip_obj}"

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if any(ip_obj in net for net in RFC1918_V4_NETWORKS):
            return False, None, f"Refused private RFC1918 IP {ip_obj}"
    elif ip_obj in RFC4193_V6_ULA:
        return False, None, f"Refused private IPv6 ULA address {ip_obj}"

    for net in allowlist_nets:
        if ip_obj.version == net.version and ip_obj in net:
            return False, None, f"Refused locally allowlisted IP {ip_obj} (matched {net})"

    return True, ip_obj, "ok"


def build_iptables_args(
    action_flag: str,
    chain: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    command_id: str,
    iptables_bin: str = "iptables",
    ip6tables_bin: str = "ip6tables",
) -> List[str]:
    """Construct exact argument list for iptables/ip6tables (never shell strings)."""
    if action_flag not in ("-I", "-D"):
        raise ValueError(f"Unsupported action flag '{action_flag}'")
    if not CHAIN_RE.match(chain):
        raise ValueError(f"Unsafe iptables chain name '{chain}'")
    safe_comment_id = re.sub(r"[^a-zA-Z0-9._-]", "", str(command_id))[:48]
    if not safe_comment_id:
        raise ValueError("Invalid command_id for iptables comment")
    binary = ip6tables_bin if ip_obj.version == 6 else iptables_bin
    return [
        binary,
        action_flag,
        chain,
        "-s",
        str(ip_obj),
        "-m",
        "comment",
        "--comment",
        f"cybershield:{safe_comment_id}",
        "-j",
        "DROP",
    ]


class CyberShieldAgent:
    """Pull-model on-prem firewall agent."""

    def __init__(
        self,
        config: Dict[str, Any],
        api_key: str,
        enforce: bool = False,
        session: Optional[requests.Session] = None,
    ):
        self.api_base_url = str(config["api_base_url"]).rstrip("/")
        self.api_key = str(api_key).strip()
        if not self.api_key:
            raise ValueError("Agent API key is empty; set the configured environment variable.")
        self.enforce = bool(enforce)
        self.poll_interval = max(1, int(config.get("poll_interval_seconds", 15)))
        self.max_active_rules = max(1, int(config.get("max_active_rules", 200)))
        self.timeout = max(2, int(config.get("request_timeout_seconds", 10)))
        self.iptables_bin = str(config.get("iptables_bin", "iptables"))
        self.ip6tables_bin = str(config.get("ip6tables_bin", "ip6tables"))
        self.chain = str(config.get("chain", "INPUT")).strip().upper()
        if not CHAIN_RE.match(self.chain):
            raise ValueError(f"Invalid chain '{self.chain}'")
        self.allowlist_nets = parse_allowlist(config.get("allowlist", []))

        self.session = session or requests.Session()
        self.session.headers.update({"X-Agent-Key": self.api_key})
        self.active_rules: Dict[str, Dict[str, Any]] = {}

    def _post_result(self, command_id: str, status_val: str, message: str) -> None:
        url = f"{self.api_base_url}/api/agent/commands/{command_id}/result/"
        resp = self.session.post(
            url,
            json={"status": status_val, "result_message": message[:1000]},
            timeout=self.timeout,
        )
        resp.raise_for_status()

    def _run_firewall(self, argv: List[str]) -> Tuple[bool, str]:
        if not self.enforce:
            logger.info("[DRY-RUN] Would execute: %s", " ".join(argv))
            return True, f"dry-run: {' '.join(argv)}"
        proc = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            return False, err
        return True, f"executed: {' '.join(argv)}"

    def expire_rules(self, now: Optional[datetime] = None) -> int:
        ref_now = now or datetime.now(tz=timezone.utc)
        expired_ids = [
            cid for cid, meta in self.active_rules.items() if ref_now >= meta["expires_at"]
        ]
        removed = 0
        for cid in expired_ids:
            meta = self.active_rules[cid]
            argv = build_iptables_args(
                "-D",
                self.chain,
                meta["ip_obj"],
                cid,
                iptables_bin=self.iptables_bin,
                ip6tables_bin=self.ip6tables_bin,
            )
            ok, msg = self._run_firewall(argv)
            if ok:
                del self.active_rules[cid]
                removed += 1
                if self.enforce:
                    try:
                        self._post_result(cid, "EXPIRED", f"Rule removed at TTL expiry ({msg})")
                    except Exception as exc:
                        logger.warning("Failed to report EXPIRED for %s: %s", cid, exc)
            else:
                logger.error("Failed to remove expired rule for %s (%s): %s", cid, meta["ip_obj"], msg)
        return removed

    def poll_and_apply(self, now: Optional[datetime] = None) -> Dict[str, int]:
        ref_now = now or datetime.now(tz=timezone.utc)
        url = f"{self.api_base_url}/api/agent/commands/pending/"
        resp = self.session.get(url, timeout=self.timeout)
        resp.raise_for_status()
        payload = resp.json()
        commands = payload.get("commands", [])

        stats = {"polled": len(commands), "applied": 0, "dry_run": 0, "rejected": 0, "failed": 0}
        for cmd in commands:
            cid = str(cmd["id"])
            raw_ip = str(cmd["ip"])
            expires_at = parse_iso_utc(cmd["expires_at"])

            if ref_now >= expires_at:
                self._post_result(cid, "EXPIRED", "Command already expired on pickup")
                continue

            if cid in self.active_rules:
                if self.enforce:
                    self._post_result(cid, "APPLIED", "Rule already active on host")
                continue

            ok_ip, ip_obj, reason = validate_block_ip(raw_ip, self.allowlist_nets)
            if not ok_ip or ip_obj is None:
                logger.warning("Refused command %s for IP '%s': %s", cid, raw_ip, reason)
                self._post_result(cid, "REJECTED", reason)
                stats["rejected"] += 1
                continue

            if len(self.active_rules) >= self.max_active_rules:
                msg = f"Local active rule cap reached ({self.max_active_rules})"
                logger.warning("Refused command %s: %s", cid, msg)
                self._post_result(cid, "REJECTED", msg)
                stats["rejected"] += 1
                continue

            argv = build_iptables_args(
                "-I",
                self.chain,
                ip_obj,
                cid,
                iptables_bin=self.iptables_bin,
                ip6tables_bin=self.ip6tables_bin,
            )
            ok_fw, fw_msg = self._run_firewall(argv)
            if not self.enforce:
                self.active_rules[cid] = {"ip_obj": ip_obj, "expires_at": expires_at}
                stats["dry_run"] += 1
                continue

            if ok_fw:
                self.active_rules[cid] = {"ip_obj": ip_obj, "expires_at": expires_at}
                self._post_result(cid, "APPLIED", fw_msg)
                stats["applied"] += 1
            else:
                self._post_result(cid, "FAILED", fw_msg)
                stats["failed"] += 1

        return stats

    def run_once(self, now: Optional[datetime] = None) -> Dict[str, int]:
        ref_now = now or datetime.now(tz=timezone.utc)
        expired_count = self.expire_rules(now=ref_now)
        stats = self.poll_and_apply(now=ref_now)
        stats["expired_removed"] = expired_count
        stats["active_rules"] = len(self.active_rules)
        return stats


def load_config(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Agent config file not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: Optional[List[str]] = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(description="CyberShield On-Prem Firewall Enforcement Agent")
    parser.add_argument("--config", required=True, help="Path to JSON agent configuration file")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Log intended actions without modifying iptables (default)")
    mode.add_argument("--enforce", action="store_true", help="Actually insert/remove iptables DROP rules (requires root)")
    parser.add_argument("--once", action="store_true", help="Run one expiry + poll cycle and exit")
    args = parser.parse_args(argv)

    cfg = load_config(Path(args.config))
    env_var_name = str(cfg.get("api_key_env", "CYBERSHIELD_AGENT_KEY")).strip()
    api_key = os.environ.get(env_var_name, "").strip()
    if not api_key:
        logger.error("Environment variable '%s' is not set or empty.", env_var_name)
        return 2

    enforce = bool(args.enforce) and not bool(args.dry_run)
    agent = CyberShieldAgent(cfg, api_key=api_key, enforce=enforce)
    logger.info(
        "Starting CyberShield agent (mode=%s, base=%s, chain=%s, poll=%ss)",
        "ENFORCE" if enforce else "DRY-RUN",
        agent.api_base_url,
        agent.chain,
        agent.poll_interval,
    )

    if args.once:
        summary = agent.run_once()
        logger.info("Cycle complete: %s", summary)
        return 0

    stop = False

    def _handle_sig(_signum, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _handle_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sig)

    while not stop:
        try:
            summary = agent.run_once()
            logger.info("Poll summary: %s", summary)
        except Exception as exc:
            logger.error("Agent poll error: %s", exc)
        for _ in range(agent.poll_interval):
            if stop:
                break
            time.sleep(1)

    logger.info("CyberShield agent stopped cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
