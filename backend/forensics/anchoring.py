"""External anchoring providers for CyberShield MerkleBatch roots (local no-op or OpenTimestamps)."""

from __future__ import annotations

import base64
import json
import logging
import os
from dataclasses import dataclass
from typing import Optional, Sequence

import requests

logger = logging.getLogger("cybershield.forensics.anchoring")

DEFAULT_OTS_CALENDARS = (
    "https://a.pool.opentimestamps.org/digest",
    "https://b.pool.opentimestamps.org/digest",
    "https://alice.btc.calendar.opentimestamps.org/digest",
)


@dataclass(frozen=True)
class AnchorResult:
    anchor_type: str
    anchor_status: str
    anchor_proof: str = ""


class Anchorer:
    """Base interface for Merkle root anchoring backends."""

    anchor_type = "base"

    def anchor(self, root_hex: str) -> AnchorResult:
        raise NotImplementedError


class NullAnchorer(Anchorer):
    """Local-only anchor backend (default; no external network calls)."""

    anchor_type = "none"

    def anchor(self, root_hex: str) -> AnchorResult:
        return AnchorResult(anchor_type="none", anchor_status="LOCAL", anchor_proof="")


class OpenTimestampsAnchorer(Anchorer):
    """Submit a 32-byte Merkle root SHA-256 digest to public OpenTimestamps calendar servers."""

    anchor_type = "opentimestamps"

    def __init__(
        self,
        calendars: Sequence[str] = DEFAULT_OTS_CALENDARS,
        timeout: float = 5.0,
    ):
        self.calendars = tuple(calendars)
        self.timeout = float(timeout)

    def anchor(self, root_hex: str) -> AnchorResult:
        digest = bytes.fromhex(root_hex)
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/vnd.opentimestamps.v1",
        }
        for url in self.calendars:
            try:
                resp = requests.post(url, data=digest, headers=headers, timeout=self.timeout)
                if resp.status_code == 200 and resp.content:
                    proof_payload = json.dumps({
                        "calendar": url,
                        "ots_b64": base64.b64encode(resp.content).decode("ascii"),
                    })
                    return AnchorResult(
                        anchor_type=self.anchor_type,
                        anchor_status="PENDING",
                        anchor_proof=proof_payload,
                    )
                logger.warning(f"[OTS] Calendar {url} returned HTTP {resp.status_code}")
            except requests.RequestException as exc:
                logger.warning(f"[OTS] Calendar {url} request failed: {exc}")

        return AnchorResult(
            anchor_type=self.anchor_type,
            anchor_status="PENDING",
            anchor_proof="",
        )


def get_anchorer(mode: Optional[str] = None) -> Anchorer:
    """Select anchorer from explicit mode, env MERKLE_ANCHOR, or Django settings (default none)."""
    raw = (mode or os.environ.get("MERKLE_ANCHOR", "")).strip().lower()
    if not raw:
        try:
            from django.conf import settings as django_settings
            if django_settings.configured:
                raw = str(getattr(django_settings, "MERKLE_ANCHOR", "") or "").strip().lower()
        except Exception:
            raw = ""
    if not raw or raw == "none":
        return NullAnchorer()
    if raw == "opentimestamps":
        return OpenTimestampsAnchorer()
    raise ValueError(f"Unsupported MERKLE_ANCHOR backend: {raw!r}")
