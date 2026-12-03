"""
Shared client-IP extraction utilities.

Never trusts the leftmost X-Forwarded-For entry (which is client-spoofable).
Uses TRUSTED_PROXY_COUNT to select the entry appended by trusted reverse proxies
and validates every candidate via Python's ipaddress module.
"""

import ipaddress
from typing import Optional

from django.conf import settings


def _parse_valid_ip(raw: Optional[str]) -> Optional[str]:
    """Return canonical IPv4/IPv6 string if valid, else None."""
    if not raw or not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def get_client_ip(request) -> str:
    """
    Resolve the client IP address from ``request`` safely.

    - When ``TRUSTED_PROXY_COUNT <= 0`` (safe default), ignores X-Forwarded-For
      completely and returns ``REMOTE_ADDR``.
    - When ``TRUSTED_PROXY_COUNT == N > 0``, reads ``xff_parts[-N]`` (the hop
      observed by the outermost trusted proxy), validates it with ``ipaddress``,
      and falls back to ``REMOTE_ADDR`` if missing or malformed.
    """
    meta = getattr(request, "META", {}) or {}
    raw_remote = meta.get("REMOTE_ADDR")
    remote_ip = _parse_valid_ip(raw_remote) or "0.0.0.0"

    try:
        trusted_proxy_count = max(0, int(getattr(settings, "TRUSTED_PROXY_COUNT", 0) or 0))
    except (TypeError, ValueError):
        trusted_proxy_count = 0

    if trusted_proxy_count <= 0:
        return remote_ip

    xff_header = meta.get("HTTP_X_FORWARDED_FOR")
    if not xff_header or not isinstance(xff_header, str):
        return remote_ip

    parts = [part.strip() for part in xff_header.split(",") if part.strip()]
    if len(parts) < trusted_proxy_count:
        return remote_ip

    candidate = parts[-trusted_proxy_count]
    validated = _parse_valid_ip(candidate)
    return validated if validated is not None else remote_ip
