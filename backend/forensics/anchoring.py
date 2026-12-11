"""External anchoring providers for CyberShield MerkleBatch roots (local no-op or OpenTimestamps)."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

import requests

logger = logging.getLogger("cybershield.forensics.anchoring")

DEFAULT_OTS_CALENDARS = (
    "https://a.pool.opentimestamps.org/digest",
    "https://b.pool.opentimestamps.org/digest",
    "https://alice.btc.calendar.opentimestamps.org/digest",
)

# Official OpenTimestamps binary file format constants (v1, OP_SHA256)
OTS_HEADER_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_VERSION_1 = b"\x01"
OTS_OP_SHA256 = b"\x08"
OTS_TAG_ATTESTATION = 0x00
OTS_TAG_FORK = 0xFF
OTS_PENDING_ATTESTATION_TAG = bytes.fromhex("83dfe30d2ef90c8e")
OTS_BITCOIN_ATTESTATION_TAG = bytes.fromhex("0588960d73d71901")


def _read_varuint(buf: bytes, pos: int) -> Tuple[int, int]:
    value = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, pos
        shift += 7
    raise ValueError("Truncated varuint in OTS stream")


def _read_varbytes(buf: bytes, pos: int) -> Tuple[bytes, int]:
    length, pos = _read_varuint(buf, pos)
    end = pos + length
    if end > len(buf):
        raise ValueError("Truncated varbytes in OTS stream")
    return buf[pos:end], end


def build_ots_bytes(root_hex: str, timestamp_fragment: bytes) -> bytes:
    """Wrap a calendar /digest response fragment in a complete v1 .ots binary proof."""
    digest = bytes.fromhex(root_hex)
    if len(digest) != 32:
        raise ValueError("OpenTimestamps SHA-256 root digest must be 32 bytes.")
    return OTS_HEADER_MAGIC + OTS_VERSION_1 + OTS_OP_SHA256 + digest + timestamp_fragment


def parse_ots_header(ots_bytes: bytes) -> Tuple[bytes, bytes]:
    """Validate an .ots header and return (32-byte digest, timestamp_fragment)."""
    prefix = OTS_HEADER_MAGIC + OTS_VERSION_1 + OTS_OP_SHA256
    if not ots_bytes.startswith(prefix) or len(ots_bytes) < len(prefix) + 32:
        raise ValueError("Invalid OpenTimestamps v1 SHA-256 .ots header")
    d_start = len(prefix)
    d_end = d_start + 32
    return ots_bytes[d_start:d_end], ots_bytes[d_end:]


def _inspect_fragment(
    frag: bytes,
    start_msg: bytes,
) -> Tuple[List[Tuple[str, str, int, int]], bool]:
    """
    Walk an OTS timestamp fragment starting at `start_msg`.

    Returns:
      - pending_entries: list of (calendar_url, commitment_hex, att_start_idx, att_end_idx)
      - has_bitcoin: True if any BitcoinBlockHeaderAttestation exists in the tree
    """
    pending: List[Tuple[str, str, int, int]] = []
    has_bitcoin = False

    def _walk(pos: int, msg: bytes) -> int:
        nonlocal has_bitcoin
        cur = msg
        while pos < len(frag):
            tag = frag[pos]
            if tag == OTS_TAG_FORK:
                pos += 1
                pos = _walk(pos, cur)
                continue
            if tag == OTS_TAG_ATTESTATION:
                att_start = pos
                pos += 1
                att_tag = frag[pos : pos + 8]
                pos += 8
                payload, pos = _read_varbytes(frag, pos)
                if att_tag == OTS_PENDING_ATTESTATION_TAG:
                    uri_bytes, _ = _read_varbytes(payload, 0)
                    pending.append((uri_bytes.decode("utf-8"), cur.hex(), att_start, pos))
                elif att_tag == OTS_BITCOIN_ATTESTATION_TAG:
                    has_bitcoin = True
                return pos

            pos += 1
            if tag == 0x08:  # OpSHA256
                cur = hashlib.sha256(cur).digest()
            elif tag == 0x02:  # OpSHA1
                cur = hashlib.sha1(cur).digest()
            elif tag == 0x03:  # OpRIPEMD160
                cur = hashlib.new("ripemd160", cur).digest()
            elif tag == 0xF0:  # OpAppend
                arg, pos = _read_varbytes(frag, pos)
                cur = cur + arg
            elif tag == 0xF1:  # OpPrepend
                arg, pos = _read_varbytes(frag, pos)
                cur = arg + cur
            elif tag == 0xF2:  # OpReverse
                cur = cur[::-1]
            elif tag == 0xF3:  # OpHexlify
                cur = cur.hex().encode("ascii")
            else:
                raise ValueError(f"Unsupported OTS opcode 0x{tag:02x}")
        return pos

    if frag:
        _walk(0, start_msg)
    return pending, has_bitcoin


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

    def upgrade(self, root_hex: str, anchor_proof: str) -> Optional[AnchorResult]:
        return None


class NullAnchorer(Anchorer):
    """Local-only anchor backend (default; no external network calls)."""

    anchor_type = "none"

    def anchor(self, root_hex: str) -> AnchorResult:
        return AnchorResult(anchor_type="none", anchor_status="LOCAL", anchor_proof="")


class OpenTimestampsAnchorer(Anchorer):
    """Submit and upgrade 32-byte Merkle root SHA-256 digests on OpenTimestamps calendars."""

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
                    fragment = resp.content
                    ots_bytes = build_ots_bytes(root_hex, fragment)
                    proof_payload = json.dumps({
                        "calendar": url,
                        "ots_b64": base64.b64encode(ots_bytes).decode("ascii"),
                        "fragment_b64": base64.b64encode(fragment).decode("ascii"),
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

    def upgrade(self, root_hex: str, anchor_proof: str) -> Optional[AnchorResult]:
        """Fetch confirmed Bitcoin block header attestation for a pending .ots proof."""
        if not anchor_proof:
            return None
        try:
            data = json.loads(anchor_proof)
            ots_bytes = base64.b64decode(data["ots_b64"])
            digest, fragment = parse_ots_header(ots_bytes)
        except Exception as exc:
            logger.warning(f"[OTS] Cannot parse stored proof for upgrade: {exc}")
            return None

        pending, has_btc = _inspect_fragment(fragment, digest)
        if has_btc:
            return AnchorResult(
                anchor_type=self.anchor_type,
                anchor_status="CONFIRMED",
                anchor_proof=anchor_proof,
            )

        headers = {"Accept": "application/vnd.opentimestamps.v1"}
        for cal_uri, commitment_hex, att_start, att_end in pending:
            url = f"{cal_uri.rstrip('/')}/timestamp/{commitment_hex}"
            try:
                resp = requests.get(url, headers=headers, timeout=self.timeout)
                if resp.status_code == 200 and resp.content:
                    up_frag = resp.content
                    _, up_has_btc = _inspect_fragment(up_frag, bytes.fromhex(commitment_hex))
                    if up_has_btc:
                        new_fragment = fragment[:att_start] + up_frag + fragment[att_end:]
                        new_ots = build_ots_bytes(root_hex, new_fragment)
                        updated = json.dumps({
                            **data,
                            "ots_b64": base64.b64encode(new_ots).decode("ascii"),
                            "fragment_b64": base64.b64encode(new_fragment).decode("ascii"),
                        })
                        return AnchorResult(
                            anchor_type=self.anchor_type,
                            anchor_status="CONFIRMED",
                            anchor_proof=updated,
                        )
            except requests.RequestException as exc:
                logger.warning(f"[OTS] Upgrade GET {url} failed: {exc}")

        return None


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
