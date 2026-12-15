"""
Privacy-Safe IP Enrichment Service (External Public IPs & Internal Assets).

Rules:
  - Private (RFC1918/ULA), loopback, link-local, multicast, reserved, CGNAT,
    and documentation IPs are NEVER sent to any external service (GeoIP or RDAP).
  - Public IPs optionally consult local MaxMind GeoLite2 .mmdb files (GEOIP_PATH);
    if files or geoip2 package are absent, return status="unavailable" cleanly.
  - RDAP lookup (3-second timeout, cached 7 days in tbl_ip_enrichment_cache) runs
    lazily only when an analyst/investigator opens an alert or escalates a case,
    never at ingestion time.
  - Internal/private IPs look up the latest tenant-scoped NetworkAsset record,
    redacting owner_name unless role is INVESTIGATOR, ORG_MANAGER, or SYS_ADMIN.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, Optional

import requests
from django.conf import settings
from django.utils import timezone

logger = logging.getLogger("cybershield.detection.enrichment")

APPROX_NOTE = "Approximate. An IP identifies a connection, not a person."
RDAP_TIMEOUT_SECONDS = 3.0
RDAP_CACHE_TTL_DAYS = 7
OWNER_VISIBLE_ROLES = frozenset({"INVESTIGATOR", "ORG_MANAGER", "SYS_ADMIN", "SUPER_ADMIN"})

RFC1918_V4_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
CGNAT_V4 = ipaddress.IPv4Network("100.64.0.0/10")
RFC4193_V6_ULA = ipaddress.IPv6Network("fc00::/7")


def _parse_and_unwrap_ip(raw_ip: Any) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    text = str(raw_ip or "").strip()
    if not text:
        return None
    try:
        ip_obj = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def classify_ip_scope(raw_ip: Any) -> str:
    """Return 'public', 'private', 'non_routable', or 'invalid'."""
    ip_obj = _parse_and_unwrap_ip(raw_ip)
    if ip_obj is None:
        return "invalid"
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if any(ip_obj in net for net in RFC1918_V4_NETWORKS) or ip_obj in CGNAT_V4:
            return "private"
    elif ip_obj in RFC4193_V6_ULA:
        return "private"

    if (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or ip_obj.is_private
    ):
        return "non_routable"
    return "public"


def _get_geoip_dir() -> Optional[Path]:
    raw = os.environ.get("GEOIP_PATH", "").strip()
    if not raw and settings.configured:
        raw = str(getattr(settings, "GEOIP_PATH", "") or "").strip()
    if not raw:
        return None
    p = Path(raw)
    return p if p.exists() and p.is_dir() else None


def lookup_geoip_local(ip_str: str) -> Dict[str, Any]:
    """Look up country, city, ASN, org from local MaxMind GeoLite2 .mmdb files."""
    geoip_dir = _get_geoip_dir()
    base = {
        "geoip_status": "unavailable",
        "country": None,
        "city": None,
        "asn": None,
        "organization": None,
    }
    if geoip_dir is None:
        return base

    try:
        import geoip2.database  # type: ignore
    except ImportError:
        return base

    city_db = geoip_dir / "GeoLite2-City.mmdb"
    asn_db = geoip_dir / "GeoLite2-ASN.mmdb"
    any_hit = False

    if city_db.exists():
        try:
            with geoip2.database.Reader(str(city_db)) as reader:
                rec = reader.city(ip_str)
                base["country"] = rec.country.name or rec.country.iso_code
                base["city"] = rec.city.name
                any_hit = True
        except Exception:
            pass

    if asn_db.exists():
        try:
            with geoip2.database.Reader(str(asn_db)) as reader:
                rec = reader.asn(ip_str)
                base["asn"] = rec.autonomous_system_number
                base["organization"] = rec.autonomous_system_organization
                any_hit = True
        except Exception:
            pass

    if any_hit:
        base["geoip_status"] = "available"
    return base


def _extract_abuse_from_entities(entities: Any) -> Optional[str]:
    """Recursively extract first abuse email (or tel/fn) from RDAP entity jCard arrays."""
    if not isinstance(entities, list):
        return None

    fallback_email: Optional[str] = None
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        roles = {str(r).lower() for r in (ent.get("roles") or [])}
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if not (isinstance(prop, list) and len(prop) >= 4):
                    continue
                pname = str(prop[0]).lower()
                pval = str(prop[3]).strip()
                if not pval:
                    continue
                if "abuse" in roles and pname == "email":
                    return pval
                if pname == "email" and "abuse" in pval.lower() and fallback_email is None:
                    fallback_email = pval
        nested = _extract_abuse_from_entities(ent.get("entities"))
        if nested:
            if "abuse" in roles:
                return nested
            if fallback_email is None:
                fallback_email = nested
    return fallback_email


def lookup_rdap_cached(ip_str: str, allow_network: bool = True) -> Dict[str, Any]:
    """Fetch public-IP abuse contact & org from RDAP (3s timeout, 7-day DB cache)."""
    from .models import IPEnrichmentCache

    now = timezone.now()
    cached = IPEnrichmentCache.objects.filter(ip_address=ip_str, expires_at__gt=now).first()
    if cached is not None:
        return {
            "rdap_status": cached.rdap_status,
            "abuse_contact": cached.abuse_contact,
            "rdap_organization": cached.organization,
            "rdap_country": cached.country,
            "cached": True,
            "fetched_at": cached.fetched_at.isoformat() if cached.fetched_at else None,
        }

    if not allow_network:
        return {
            "rdap_status": "unavailable",
            "abuse_contact": None,
            "rdap_organization": None,
            "rdap_country": None,
            "cached": False,
        }

    try:
        resp = requests.get(
            f"https://rdap.org/ip/{ip_str}",
            timeout=RDAP_TIMEOUT_SECONDS,
            headers={"Accept": "application/rdap+json, application/json"},
        )
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        logger.info("RDAP lookup unavailable for %s: %s", ip_str, exc)
        return {
            "rdap_status": "unavailable",
            "abuse_contact": None,
            "rdap_organization": None,
            "rdap_country": None,
            "cached": False,
        }

    abuse = _extract_abuse_from_entities(data.get("entities"))
    org_name = str(data.get("name") or "").strip() or None
    country_code = str(data.get("country") or "").strip() or None

    expires_at = now + timedelta(days=RDAP_CACHE_TTL_DAYS)
    obj, _ = IPEnrichmentCache.objects.update_or_create(
        ip_address=ip_str,
        defaults={
            "country": country_code,
            "organization": org_name,
            "abuse_contact": abuse,
            "rdap_status": "available",
            "expires_at": expires_at,
        },
    )
    return {
        "rdap_status": "available",
        "abuse_contact": abuse,
        "rdap_organization": org_name,
        "rdap_country": country_code,
        "cached": False,
        "fetched_at": obj.fetched_at.isoformat() if obj.fetched_at else now.isoformat(),
    }


def enrich_public_ip(ip_str: str, allow_rdap: bool = True) -> Dict[str, Any]:
    """Enrich a strictly verified PUBLIC IP via local GeoIP + lazy cached RDAP."""
    if classify_ip_scope(ip_str) != "public":
        raise ValueError(f"Refused external lookup for non-public IP '{ip_str}'")

    geo = lookup_geoip_local(ip_str)
    rdap = lookup_rdap_cached(ip_str, allow_network=allow_rdap)
    return {
        "ip": ip_str,
        "scope": "external_public",
        "geoip_status": geo["geoip_status"],
        "rdap_status": rdap["rdap_status"],
        "country": geo["country"] or rdap.get("rdap_country"),
        "city": geo["city"],
        "asn": geo["asn"],
        "organization": geo["organization"] or rdap.get("rdap_organization"),
        "abuse_contact": rdap.get("abuse_contact"),
        "rdap_cached": rdap.get("cached", False),
        "fetched_at": rdap.get("fetched_at"),
        "note": APPROX_NOTE,
    }


def enrich_internal_ip(
    tenant: Any,
    ip_str: str,
    user_role: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Look up the latest tenant-scoped NetworkAsset for an internal/private IP.
    Personal data (owner_name) is only returned to INVESTIGATOR, ORG_MANAGER,
    or SYS_ADMIN (never to ANALYST).
    """
    from core.models import NetworkAsset

    asset = None
    if tenant is not None:
        asset = (
            NetworkAsset.objects.filter(tenant=tenant, ip_address=ip_str)
            .order_by("-last_seen", "-asset_id")
            .first()
        )

    role_norm = str(user_role or "").strip().upper()
    can_see_owner = role_norm in OWNER_VISIBLE_ROLES

    if asset is None:
        return {
            "ip": ip_str,
            "scope": classify_ip_scope(ip_str),
            "geoip_status": "skipped_internal",
            "rdap_status": "skipped_internal",
            "asset_found": False,
            "asset": None,
            "owner_visible": can_see_owner,
            "note": APPROX_NOTE,
        }

    asset_payload: Dict[str, Any] = {
        "asset_id": asset.asset_id,
        "ip": asset.ip_address,
        "mac": asset.mac or None,
        "hostname": asset.hostname or None,
        "device_label": asset.device_label or asset.asset_name,
        "location_label": asset.location_label or None,
        "criticality": asset.criticality,
        "source": asset.source,
        "status": asset.status,
        "last_seen": asset.last_seen.isoformat() if asset.last_seen else None,
    }
    if can_see_owner:
        asset_payload["owner_name"] = asset.owner_name or None

    return {
        "ip": ip_str,
        "scope": classify_ip_scope(ip_str),
        "geoip_status": "skipped_internal",
        "rdap_status": "skipped_internal",
        "asset_found": True,
        "asset": asset_payload,
        "owner_visible": can_see_owner,
        "note": APPROX_NOTE,
    }


def enrich_ip(
    tenant: Any,
    raw_ip: Any,
    user_role: Optional[str] = None,
    allow_rdap: bool = True,
) -> Dict[str, Any]:
    """
    Unified privacy-safe IP enrichment dispatcher.

    - Public IP: optional local GeoIP + lazy cached RDAP (3s timeout, 7-day TTL).
    - Private/Non-routable IP: NEVER contacts external services; looks up the
      latest tenant-scoped NetworkAsset (hiding owner_name from Analysts).
    """
    ip_obj = _parse_and_unwrap_ip(raw_ip)
    if ip_obj is None:
        return {
            "ip": str(raw_ip or ""),
            "scope": "invalid",
            "status": "unavailable",
            "note": APPROX_NOTE,
        }

    ip_str = str(ip_obj)
    scope = classify_ip_scope(ip_str)
    if scope == "public":
        return enrich_public_ip(ip_str, allow_rdap=allow_rdap)

    return enrich_internal_ip(tenant, ip_str, user_role=user_role)
