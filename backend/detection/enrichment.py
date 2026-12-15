"""
Privacy-Safe IP Enrichment Service (External Public IPs & Internal Assets).

Rules:
  - Private (RFC1918/ULA), loopback, link-local, multicast, reserved, CGNAT,
    and documentation IPs are NEVER sent to any external service (GeoIP or RDAP).
  - Public IPs auto-detect local .mmdb databases in GEOIP_PATH via `maxminddb`
    (matching City, ASN, or Country in metadata database_type regardless of filename)
    and return DB-IP / GeoLite2 attribution, degrading cleanly to "unavailable".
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
from datetime import datetime, timedelta, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests
from django.conf import settings
from django.utils import timezone

logger = logging.getLogger("cybershield.detection.enrichment")

APPROX_NOTE = "Approximate. An IP identifies a connection, not a person."
DBIP_ATTRIBUTION = "IP Geolocation by DB-IP, https://db-ip.com"
MAXMIND_ATTRIBUTION = "This product includes GeoLite2 data created by MaxMind, https://www.maxmind.com"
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
    if settings.configured:
        raw = str(getattr(settings, "GEOIP_PATH", "") or "").strip()
    else:
        raw = os.environ.get("GEOIP_PATH", "").strip()
    if not raw:
        return None
    p = Path(raw)
    return p if p.exists() and p.is_dir() else None


def _detect_provider(database_type: str, description: Any = None) -> tuple[str, str]:
    desc_text = ""
    if isinstance(description, dict):
        desc_text = " ".join(str(v) for v in description.values())
    elif description:
        desc_text = str(description)
    combined = f"{database_type} {desc_text}".lower()
    if "dbip" in combined or "db-ip" in combined:
        return "DB-IP", DBIP_ATTRIBUTION
    return "GeoLite2", MAXMIND_ATTRIBUTION


def inspect_geoip_directory(geoip_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """
    Scan GEOIP_PATH for .mmdb files and inspect their metadata via maxminddb.
    Returns metadata dicts with path, database_type, roles, provider, build_date, age_days.
    """
    target_dir = geoip_dir if geoip_dir is not None else _get_geoip_dir()
    if target_dir is None or not target_dir.exists() or not target_dir.is_dir():
        return []
    try:
        import maxminddb
    except ImportError:
        return []

    now_utc = datetime.now(tz=dt_timezone.utc)
    found: List[Dict[str, Any]] = []
    for mmdb_path in sorted(target_dir.glob("*.mmdb")):
        try:
            with maxminddb.open_database(str(mmdb_path)) as reader:
                meta = reader.metadata()
                db_type = str(getattr(meta, "database_type", "") or "")
                desc = getattr(meta, "description", None)
                build_epoch = getattr(meta, "build_epoch", None)
                provider, attribution = _detect_provider(db_type, desc)

                db_lower = db_type.lower()
                kinds = [k for k in ("City", "ASN", "Country") if k.lower() in db_lower]
                if not kinds:
                    continue

                build_dt = (
                    datetime.fromtimestamp(int(build_epoch), tz=dt_timezone.utc)
                    if build_epoch is not None
                    else None
                )
                age_days = round((now_utc - build_dt).total_seconds() / 86400.0, 1) if build_dt else None
                found.append({
                    "file": mmdb_path.name,
                    "path": str(mmdb_path),
                    "database_type": db_type,
                    "kinds": kinds,
                    "provider": provider,
                    "attribution": attribution,
                    "build_epoch": int(build_epoch) if build_epoch is not None else 0,
                    "build_date": build_dt.date().isoformat() if build_dt else None,
                    "age_days": age_days,
                    "stale_gt_60_days": bool(age_days is not None and age_days > 60.0),
                })
        except Exception as exc:
            logger.warning("Failed inspecting MMDB '%s': %s", mmdb_path, exc)
            continue
    return found


def lookup_geoip_local(ip_str: str) -> Dict[str, Any]:
    """
    Look up country, city, ASN, and organization from any City/Country/ASN .mmdb
    files in GEOIP_PATH using maxminddb directly (supporting both DB-IP Lite and GeoLite2).
    """
    base: Dict[str, Any] = {
        "geoip_status": "unavailable",
        "provider": None,
        "attribution": None,
        "country": None,
        "city": None,
        "asn": None,
        "organization": None,
    }
    geoip_dir = _get_geoip_dir()
    if geoip_dir is None:
        return base

    try:
        import maxminddb
    except ImportError:
        return base

    entries = inspect_geoip_directory(geoip_dir)
    if not entries:
        return base

    # When multiple DBs serve the same kind (e.g. multiple City .mmdb files), pick the newest build date.
    selected: List[Dict[str, Any]] = []
    seen_paths: set[str] = set()
    for role in ("City", "ASN", "Country"):
        candidates = [e for e in entries if role in e["kinds"]]
        if candidates:
            best = max(candidates, key=lambda e: (e.get("build_epoch") or 0, e["file"]))
            if best["path"] not in seen_paths:
                seen_paths.add(best["path"])
                selected.append(best)

    any_hit = False
    providers_used: List[str] = []
    attributions_used: List[str] = []

    for info in selected:
        try:
            with maxminddb.open_database(info["path"]) as reader:
                rec = reader.get(ip_str)
        except Exception as exc:
            logger.warning("GeoIP lookup error in %s for %s: %s", info["file"], ip_str, exc)
            continue
        if not isinstance(rec, dict):
            continue

        any_hit = True
        if info["provider"] not in providers_used:
            providers_used.append(info["provider"])
        if info["attribution"] not in attributions_used:
            attributions_used.append(info["attribution"])

        country_obj = rec.get("country") or rec.get("registered_country") or {}
        if isinstance(country_obj, dict) and base["country"] is None:
            names = country_obj.get("names") or {}
            base["country"] = (
                (names.get("en") if isinstance(names, dict) else None)
                or country_obj.get("iso_code")
            )

        city_obj = rec.get("city") or {}
        if isinstance(city_obj, dict) and base["city"] is None:
            c_names = city_obj.get("names") or {}
            base["city"] = c_names.get("en") if isinstance(c_names, dict) else None

        traits = rec.get("traits") if isinstance(rec.get("traits"), dict) else {}
        if base["asn"] is None:
            asn_val = rec.get("autonomous_system_number") or traits.get("autonomous_system_number")
            if asn_val is not None:
                base["asn"] = int(asn_val)
        if base["organization"] is None:
            org_val = rec.get("autonomous_system_organization") or traits.get("autonomous_system_organization")
            if org_val:
                base["organization"] = str(org_val)

    if any_hit:
        base["geoip_status"] = "available"
        base["provider"] = providers_used[0] if len(providers_used) == 1 else " + ".join(providers_used)
        base["attribution"] = " | ".join(attributions_used)
    return base


def _extract_abuse_from_entities(entities: Any) -> Optional[str]:
    """Recursively extract first abuse email from RDAP entity jCard arrays."""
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
        "provider": geo["provider"],
        "attribution": geo["attribution"],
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
