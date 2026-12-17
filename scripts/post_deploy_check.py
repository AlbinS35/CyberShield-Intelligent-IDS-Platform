#!/usr/bin/env python3
"""
Stdlib-only post-deploy smoke verification for CyberShield preview and production services.

Usage:
    python scripts/post_deploy_check.py https://your-service.onrender.com --timeout 60
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

ALLOWED_TENANT_FIELDS = {"id", "name", "slug", "industry", "is_active"}
REQUIRED_TENANT_FIELDS = {"id", "name", "slug"}


def _http_get(url: str, timeout: float) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(resp.getcode())
            headers = {str(k): str(v) for k, v in resp.headers.items()}
            body = resp.read()
            return status, headers, body
    except urllib.error.HTTPError as exc:
        headers = {str(k): str(v) for k, v in (exc.headers.items() if exc.headers else [])}
        body = exc.read() if exc.fp is not None else b""
        return int(exc.code), headers, body


def _parse_json(body: bytes) -> Any:
    return json.loads(body.decode("utf-8"))


def run_checks(
    base_url: str,
    timeout: float = 60.0,
    fetcher: Optional[Callable[[str, float], Tuple[int, Dict[str, str], bytes]]] = None,
) -> int:
    base = base_url.strip().rstrip("/")
    get_fn = fetcher or _http_get
    collected_headers: List[Tuple[str, Dict[str, str]]] = []
    failures = 0

    def record(name: str, ok: bool, detail: str) -> None:
        nonlocal failures
        label = "PASS" if ok else "FAIL"
        if not ok:
            failures += 1
        print(f"[{label}] {name}: {detail}")

    # 1. GET /api/health/ -> 200 and JSON has only {"status": "ok" | "degraded"}
    try:
        code, hdrs, body = get_fn(f"{base}/api/health/", timeout)
        collected_headers.append(("/api/health/", hdrs))
        data = _parse_json(body)
        ok = (
            code == 200
            and isinstance(data, dict)
            and set(data.keys()) == {"status"}
            and data.get("status") in ("ok", "degraded")
        )
        record("GET /api/health/", ok, f"status={code}, body={data}")
    except Exception as exc:
        record("GET /api/health/", False, f"error: {exc}")

    # 2. GET /api/health/detail/ without token -> 401 or 403
    try:
        code, hdrs, _ = get_fn(f"{base}/api/health/detail/", timeout)
        collected_headers.append(("/api/health/detail/", hdrs))
        record("GET /api/health/detail/ (unauth)", code in (401, 403), f"status={code}")
    except Exception as exc:
        record("GET /api/health/detail/ (unauth)", False, f"error: {exc}")

    # 3. GET /api/seed/ -> 404
    try:
        code, hdrs, _ = get_fn(f"{base}/api/seed/", timeout)
        collected_headers.append(("/api/seed/", hdrs))
        record("GET /api/seed/", code == 404, f"status={code}")
    except Exception as exc:
        record("GET /api/seed/", False, f"error: {exc}")

    # 4. GET /api/auth/debug-ip/ without token -> 401, 403, or 404 (never 200)
    try:
        code, hdrs, _ = get_fn(f"{base}/api/auth/debug-ip/", timeout)
        collected_headers.append(("/api/auth/debug-ip/", hdrs))
        record("GET /api/auth/debug-ip/ (unauth)", code in (401, 403, 404) and code != 200, f"status={code}")
    except Exception as exc:
        record("GET /api/auth/debug-ip/ (unauth)", False, f"error: {exc}")

    # 5. GET /api/auth/tenants/ -> 200 and items contain only allowed public selector fields
    try:
        code, hdrs, body = get_fn(f"{base}/api/auth/tenants/", timeout)
        collected_headers.append(("/api/auth/tenants/", hdrs))
        payload = _parse_json(body)
        items = payload.get("results") if isinstance(payload, dict) else payload
        valid_items = isinstance(items, list) and all(
            isinstance(item, dict)
            and REQUIRED_TENANT_FIELDS.issubset(item.keys())
            and set(item.keys()).issubset(ALLOWED_TENANT_FIELDS)
            for item in items
        )
        record(
            "GET /api/auth/tenants/",
            code == 200 and valid_items,
            f"status={code}, count={len(items) if isinstance(items, list) else 'invalid'}",
        )
    except Exception as exc:
        record("GET /api/auth/tenants/", False, f"error: {exc}")

    # 6. No response header value contains the word "password"
    leaking_endpoints = [
        ep
        for ep, hdrs in collected_headers
        if any("password" in str(val).lower() for val in hdrs.values())
    ]
    record(
        "Response headers free of 'password'",
        len(leaking_endpoints) == 0,
        "clean" if not leaking_endpoints else f"matched in {leaking_endpoints}",
    )

    return 0 if failures == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a live CyberShield deployment.")
    parser.add_argument("base_url", help="Base URL of the deployed backend (e.g. https://app.onrender.com)")
    parser.add_argument("--timeout", type=float, default=60.0, help="HTTP request timeout seconds (default: 60)")
    args = parser.parse_args()
    return run_checks(args.base_url, timeout=args.timeout)


if __name__ == "__main__":
    sys.exit(main())
