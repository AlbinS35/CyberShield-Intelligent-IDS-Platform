"""Standalone OpenTimestamps smoke test: submits a random SHA-256 digest and writes a .ots proof file."""

import argparse
import base64
import json
import secrets
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from forensics.anchoring import OpenTimestampsAnchorer  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Submit a random 32-byte digest to OpenTimestamps calendar")
    parser.add_argument("--out", default=None, help="Output .ots path (default: temp directory)")
    args = parser.parse_args()

    digest_hex = secrets.token_bytes(32).hex()
    anchorer = OpenTimestampsAnchorer()
    res = anchorer.anchor(digest_hex)
    if not res.anchor_proof:
        print("FAILED: calendar did not return an OTS commitment.", file=sys.stderr)
        return 1

    payload = json.loads(res.anchor_proof)
    ots_bytes = base64.b64decode(payload["ots_b64"])

    out_path = Path(args.out) if args.out else (Path(tempfile.gettempdir()) / f"cybershield_ots_{digest_hex[:12]}.ots")
    out_path.write_bytes(ots_bytes)

    print(f"digest_hex={digest_hex}")
    print(f"calendar={payload['calendar']}")
    print(f"ots_path={out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
