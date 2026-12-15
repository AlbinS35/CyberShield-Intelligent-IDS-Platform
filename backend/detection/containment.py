"""
Containment Safety Guards & IP Blockability Helpers.

Shared by automated playbook execution, on-prem command dispatch, and API validation.
No LLM is ever consulted in this path; every rule is deterministic.
"""

from __future__ import annotations

import ipaddress
import os
from datetime import datetime, timedelta, timezone as dt_timezone
from typing import Iterable, Tuple

from django.conf import settings
from django.db.models import Q

RFC1918_V4_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
RFC4193_V6_ULA = ipaddress.IPv6Network("fc00::/7")

DEFAULT_AUTO_BLOCK_TTL_MINUTES = 60
MAX_AUTO_BLOCK_TTL_MINUTES = 1440
DEFAULT_AUTO_BLOCK_MAX_ACTIVE = 200


def _normalize_ip(raw_ip: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    text = str(raw_ip or "").strip()
    if not text:
        raise ValueError("Empty IP address")
    ip_obj = ipaddress.ip_address(text)
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:10.0.0.1) so RFC1918/loopback checks apply uniformly
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def get_platform_own_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Collect platform's own IP addresses/CIDRs from settings and environment."""
    candidates: list[str] = []

    if settings.configured:
        own = getattr(settings, "PLATFORM_OWN_IPS", None)
        if isinstance(own, str):
            candidates.extend(p.strip() for p in own.replace(",", " ").split() if p.strip())
        elif isinstance(own, Iterable):
            candidates.extend(str(p).strip() for p in own if str(p).strip())

        for host in getattr(settings, "ALLOWED_HOSTS", []) or []:
            h = str(host).strip()
            if h and h not in {"*", "localhost", "testserver"}:
                candidates.append(h)

    env_own = os.environ.get("PLATFORM_OWN_IPS", "").strip()
    if env_own:
        candidates.extend(p.strip() for p in env_own.replace(",", " ").split() if p.strip())

    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in candidates:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return networks


def get_private_block_allowed_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """
    Collect explicitly allowed private (RFC1918/ULA) lab CIDRs from settings/env.
    Defaults to EMPTY in production.
    """
    candidates: list[str] = []
    env_val = os.environ.get("PRIVATE_BLOCK_ALLOWED_CIDRS", "").strip()
    if env_val:
        candidates.extend(p.strip() for p in env_val.replace(",", " ").split() if p.strip())
    elif settings.configured and hasattr(settings, "PRIVATE_BLOCK_ALLOWED_CIDRS"):
        val = getattr(settings, "PRIVATE_BLOCK_ALLOWED_CIDRS")
        if isinstance(val, str):
            candidates.extend(p.strip() for p in val.replace(",", " ").split() if p.strip())
        elif isinstance(val, Iterable):
            candidates.extend(str(p).strip() for p in val if str(p).strip())

    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in candidates:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return networks


def is_blockable_ip(tenant, ip: object) -> Tuple[bool, str]:
    """
    Validate whether `ip` is safe to auto-block for `tenant`.

    Always refuses:
      - invalid or empty IP syntax
      - unspecified (0.0.0.0, ::)
      - loopback (127.0.0.0/8, ::1)
      - link-local (169.254.0.0/16, fe80::/10)
      - multicast (224.0.0.0/4, ff00::/8)
      - reserved (240.0.0.0/4, etc.)
      - platform's own configured addresses
      - per-tenant (or global) IPAllowlist entries

    Private RFC1918 (10/8, 172.16/12, 192.168/16) and IPv6 ULA (fc00::/7) are
    refused by default unless the IP falls inside PRIVATE_BLOCK_ALLOWED_CIDRS
    (lab/isolated mode only) AND passes all always-refused checks above.
    """
    try:
        ip_obj = _normalize_ip(ip)
    except ValueError:
        return False, f"Invalid IP address '{ip}'"

    if ip_obj.is_unspecified:
        return False, f"Refused unspecified IP {ip_obj}"
    if ip_obj.is_loopback:
        return False, f"Refused loopback IP {ip_obj}"
    if ip_obj.is_link_local:
        return False, f"Refused link-local IP {ip_obj}"
    if ip_obj.is_multicast:
        return False, f"Refused multicast IP {ip_obj}"
    if ip_obj.is_reserved:
        return False, f"Refused reserved IP {ip_obj}"

    for own_net in get_platform_own_networks():
        if ip_obj.version == own_net.version and ip_obj in own_net:
            return False, f"Refused platform's own IP {ip_obj}"

    from .models import IPAllowlist

    qs = IPAllowlist.objects.filter(is_active=True)
    if tenant is not None:
        qs = qs.filter(Q(tenant=tenant) | Q(tenant__isnull=True))
    else:
        qs = qs.filter(tenant__isnull=True)

    for entry in qs.only("ip_or_cidr"):
        try:
            net = ipaddress.ip_network(entry.ip_or_cidr.strip(), strict=False)
        except ValueError:
            continue
        if ip_obj.version == net.version and ip_obj in net:
            return False, f"Refused allowlisted IP {ip_obj} (matched {entry.ip_or_cidr})"

    is_priv_rfc = (
        any(ip_obj in net for net in RFC1918_V4_NETWORKS)
        if isinstance(ip_obj, ipaddress.IPv4Address)
        else (ip_obj in RFC4193_V6_ULA)
    )
    if is_priv_rfc:
        lab_nets = get_private_block_allowed_networks()
        if not any(ip_obj.version == net.version and ip_obj in net for net in lab_nets):
            label = "private RFC1918 IP" if ip_obj.version == 4 else "private IPv6 ULA address"
            return False, f"Refused {label} {ip_obj}"

    return True, "ok"


def get_auto_block_ttl_minutes() -> int:
    raw = DEFAULT_AUTO_BLOCK_TTL_MINUTES
    if settings.configured and hasattr(settings, "AUTO_BLOCK_TTL_MINUTES"):
        raw = getattr(settings, "AUTO_BLOCK_TTL_MINUTES")
    else:
        raw = os.environ.get("AUTO_BLOCK_TTL_MINUTES", DEFAULT_AUTO_BLOCK_TTL_MINUTES)
    try:
        minutes = int(raw)
    except (TypeError, ValueError):
        minutes = DEFAULT_AUTO_BLOCK_TTL_MINUTES
    return max(1, min(MAX_AUTO_BLOCK_TTL_MINUTES, minutes))


def compute_auto_block_expires_at(now: datetime | None = None) -> datetime:
    base = now or datetime.now(tz=dt_timezone.utc)
    return base + timedelta(minutes=get_auto_block_ttl_minutes())


def get_active_block_cap() -> int:
    raw = DEFAULT_AUTO_BLOCK_MAX_ACTIVE
    if settings.configured and hasattr(settings, "AUTO_BLOCK_MAX_ACTIVE"):
        raw = getattr(settings, "AUTO_BLOCK_MAX_ACTIVE")
    else:
        raw = os.environ.get("AUTO_BLOCK_MAX_ACTIVE", DEFAULT_AUTO_BLOCK_MAX_ACTIVE)
    try:
        cap = int(raw)
    except (TypeError, ValueError):
        cap = DEFAULT_AUTO_BLOCK_MAX_ACTIVE
    return max(1, cap)


def check_and_enforce_active_block_cap(tenant, target_ip: str, now: datetime | None = None) -> Tuple[bool, str]:
    """
    Expire stale blocks for `tenant` and verify the active-block cap is not exceeded.
    An already-active block for the exact same `target_ip` (renewal) does not trip the cap.
    """
    from .models import IPBlocklist

    ref_now = now or datetime.now(tz=dt_timezone.utc)
    IPBlocklist.objects.filter(
        tenant=tenant,
        is_active=True,
        expires_at__isnull=False,
        expires_at__lte=ref_now,
    ).update(is_active=False)

    if IPBlocklist.objects.filter(tenant=tenant, ip_address=target_ip, is_active=True).exists():
        return True, "existing_active_block_renewal"

    cap = get_active_block_cap()
    active_count = IPBlocklist.objects.filter(tenant=tenant, is_active=True).count()
    if active_count >= cap:
        return False, f"Refused: per-tenant active block cap reached ({active_count}/{cap})"
    return True, "ok"


AGENT_ONLINE_WINDOW_MINUTES = 5


def get_online_agent_for_tenant(tenant, now: datetime | None = None):
    """Return the most recently seen active EnforcementAgent within the last 5 minutes, else None."""
    from .models import EnforcementAgent

    ref_now = now or datetime.now(tz=dt_timezone.utc)
    cutoff = ref_now - timedelta(minutes=AGENT_ONLINE_WINDOW_MINUTES)
    return (
        EnforcementAgent.objects.filter(
            tenant=tenant,
            is_active=True,
            last_seen__gte=cutoff,
        )
        .order_by("-last_seen")
        .first()
    )


def find_active_block_or_queued_command(tenant, safe_ip: str, now: datetime | None = None):
    """
    Expire stale IPBlocklist / QUEUED BlockCommand rows for `tenant`, then return
    (active_block, active_or_queued_cmd) if either already covers `safe_ip`.
    """
    from django.db.models import Q
    from .models import BlockCommand, IPBlocklist

    ref_now = now or datetime.now(tz=dt_timezone.utc)
    IPBlocklist.objects.filter(
        tenant=tenant,
        is_active=True,
        expires_at__isnull=False,
        expires_at__lte=ref_now,
    ).update(is_active=False)
    BlockCommand.objects.filter(
        tenant=tenant,
        status=BlockCommand.Status.QUEUED,
        expires_at__lte=ref_now,
    ).update(status=BlockCommand.Status.EXPIRED, result_message="Expired before pickup")

    active_block = (
        IPBlocklist.objects.filter(tenant=tenant, ip_address=safe_ip, is_active=True)
        .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=ref_now))
        .first()
    )
    active_cmd = (
        BlockCommand.objects.filter(
            tenant=tenant,
            ip=safe_ip,
            status__in=[BlockCommand.Status.QUEUED, BlockCommand.Status.APPLIED],
            expires_at__gt=ref_now,
        )
        .order_by("-created_at")
        .first()
    )
    return active_block, active_cmd


def queue_block_command(
    tenant,
    ip: object,
    reason: str,
    alert=None,
    playbook_execution=None,
    agent=None,
    now: datetime | None = None,
):
    """
    Create a QUEUED BlockCommand after re-validating with is_blockable_ip,
    deduplicating against any existing unexpired QUEUED or APPLIED command for
    (tenant, ip).
    """
    from .models import BlockCommand

    allowed, reject_reason = is_blockable_ip(tenant, ip)
    if not allowed:
        raise ValueError(reject_reason)
    safe_ip = str(_normalize_ip(ip))
    ref_now = now or datetime.now(tz=dt_timezone.utc)
    expires_at = compute_auto_block_expires_at(now=ref_now)

    _blk, existing_cmd = find_active_block_or_queued_command(tenant, safe_ip, now=ref_now)
    if existing_cmd is not None:
        if expires_at > existing_cmd.expires_at:
            existing_cmd.expires_at = expires_at
            existing_cmd.save(update_fields=["expires_at"])
        return existing_cmd

    target_agent = agent if agent is not None else get_online_agent_for_tenant(tenant, now=ref_now)
    return BlockCommand.objects.create(
        tenant=tenant,
        agent=target_agent,
        alert=alert,
        playbook_execution=playbook_execution,
        ip=safe_ip,
        reason=(reason or "")[:500],
        expires_at=expires_at,
        status=BlockCommand.Status.QUEUED,
    )
