"""
Import internal NetworkAsset inventory from a DHCP lease export or asset register CSV.

Supports validation (IP, MAC, criticality) and --dry-run (rolls back without saving).
"""

from __future__ import annotations

import csv
import ipaddress
import re
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from authentication.models import Tenant
from core.models import NetworkAsset

MAC_COLON_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
MAC_CISCO_RE = re.compile(r"^([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}$")
VALID_CRITICALITIES = {c for c, _ in NetworkAsset.Criticality.choices}
VALID_SOURCES = {s for s, _ in NetworkAsset.Source.choices}


def _norm_col_map(fieldnames: List[str]) -> Dict[str, str]:
    return {str(col).strip().lower().replace(" ", "_"): col for col in fieldnames if col}


def _get_field(row: Dict[str, Any], col_map: Dict[str, str], aliases: Tuple[str, ...]) -> str:
    for alias in aliases:
        orig = col_map.get(alias)
        if orig is not None and row.get(orig) is not None:
            val = str(row[orig]).strip()
            if val:
                return val
    return ""


def _parse_last_seen(raw: str) -> Optional[datetime]:
    if not raw:
        return timezone.now()
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.fromisoformat(text) if fmt is None else datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=dt_timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def normalize_mac(raw_mac: str) -> str:
    m = raw_mac.strip()
    if not m:
        return ""
    if MAC_COLON_RE.match(m):
        return m.lower().replace("-", ":")
    if MAC_CISCO_RE.match(m):
        hex_only = m.replace(".", "").lower()
        return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))
    raise ValueError(f"Invalid MAC address '{raw_mac}'")


def import_assets_from_csv(
    csv_path: Path,
    tenant: Tenant,
    default_source: str = NetworkAsset.Source.CSV,
    dry_run: bool = False,
) -> Dict[str, Any]:
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")
    src_norm = default_source.strip().upper()
    if src_norm not in VALID_SOURCES:
        raise ValueError(f"Invalid source '{default_source}'; expected one of {sorted(VALID_SOURCES)}")

    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            raise ValueError("CSV file has no header row.")
        col_map = _norm_col_map(list(reader.fieldnames))
        rows = list(reader)

    created = 0
    updated = 0
    errors: List[Dict[str, Any]] = []

    with transaction.atomic():
        for line_no, row in enumerate(rows, start=2):
            raw_ip = _get_field(row, col_map, ("ip", "ip_address", "client_ip"))
            if not raw_ip:
                errors.append({"row": line_no, "error": "Missing IP address"})
                continue
            try:
                ip_norm = str(ipaddress.ip_address(raw_ip))
            except ValueError:
                errors.append({"row": line_no, "error": f"Invalid IP address '{raw_ip}'"})
                continue

            raw_mac = _get_field(row, col_map, ("mac", "mac_address", "hardware_address"))
            try:
                mac_norm = normalize_mac(raw_mac)
            except ValueError as exc:
                errors.append({"row": line_no, "error": str(exc)})
                continue

            raw_crit = _get_field(row, col_map, ("criticality", "risk_tier")).upper() or "MEDIUM"
            if raw_crit not in VALID_CRITICALITIES:
                errors.append({"row": line_no, "error": f"Invalid criticality '{raw_crit}'"})
                continue

            raw_src = (_get_field(row, col_map, ("source",)) or src_norm).upper()
            if raw_src not in VALID_SOURCES:
                errors.append({"row": line_no, "error": f"Invalid source '{raw_src}'"})
                continue

            last_seen_raw = _get_field(row, col_map, ("last_seen", "lease_start", "timestamp"))
            last_seen_dt = _parse_last_seen(last_seen_raw)
            if last_seen_dt is None:
                errors.append({"row": line_no, "error": f"Invalid timestamp '{last_seen_raw}'"})
                continue

            hostname = _get_field(row, col_map, ("hostname", "host", "client_hostname"))[:255]
            device_label = _get_field(
                row, col_map, ("device_label", "device", "asset_name", "name")
            )[:255]
            owner_name = _get_field(row, col_map, ("owner_name", "owner", "user"))[:255]
            location_label = _get_field(
                row, col_map, ("location_label", "location", "department")
            )[:255]
            os_type = _get_field(row, col_map, ("os_type", "os"))[:100]

            lookup_kwargs: Dict[str, Any] = {"tenant": tenant, "ip_address": ip_norm}
            if mac_norm:
                lookup_kwargs["mac"] = mac_norm

            existing = NetworkAsset.objects.filter(**lookup_kwargs).order_by("-last_seen", "-asset_id").first()
            if existing is None and mac_norm:
                existing = (
                    NetworkAsset.objects.filter(tenant=tenant, ip_address=ip_norm, mac="")
                    .order_by("-last_seen", "-asset_id")
                    .first()
                )

            if existing is not None:
                existing.mac = mac_norm or existing.mac
                existing.hostname = hostname or existing.hostname
                existing.device_label = device_label or existing.device_label
                existing.asset_name = device_label or hostname or existing.asset_name or ip_norm
                existing.owner_name = owner_name or existing.owner_name
                existing.location_label = location_label or existing.location_label
                existing.os_type = os_type or existing.os_type
                existing.criticality = raw_crit
                existing.source = raw_src
                existing.last_seen = last_seen_dt
                existing.save()
                updated += 1
            else:
                NetworkAsset.objects.create(
                    tenant=tenant,
                    ip_address=ip_norm,
                    mac=mac_norm,
                    hostname=hostname,
                    device_label=device_label or hostname or ip_norm,
                    asset_name=device_label or hostname or ip_norm,
                    owner_name=owner_name,
                    location_label=location_label,
                    os_type=os_type,
                    criticality=raw_crit,
                    source=raw_src,
                    last_seen=last_seen_dt,
                )
                created += 1

        if dry_run:
            transaction.set_rollback(True)

    return {
        "rows_total": len(rows),
        "created": created,
        "updated": updated,
        "errors": errors,
        "dry_run": dry_run,
    }


class Command(BaseCommand):
    help = "Import internal NetworkAsset inventory from a CSV (DHCP lease export or asset register)."

    def add_arguments(self, parser):
        parser.add_argument("--csv", required=True, help="Path to CSV file")
        parser.add_argument("--tenant", required=True, help="Tenant slug or UUID")
        parser.add_argument(
            "--source",
            default=NetworkAsset.Source.CSV,
            choices=sorted(VALID_SOURCES),
        )
        parser.add_argument("--dry-run", action="store_true", help="Validate without saving changes")

    def handle(self, *args, **options):
        tenant_ref = options["tenant"].strip()
        tenant = Tenant.objects.filter(slug=tenant_ref).first()
        if tenant is None:
            try:
                tenant = Tenant.objects.filter(id=tenant_ref).first()
            except Exception:
                tenant = None
        if tenant is None:
            raise CommandError(f"Tenant '{tenant_ref}' not found.")

        try:
            summary = import_assets_from_csv(
                csv_path=Path(options["csv"]),
                tenant=tenant,
                default_source=options["source"],
                dry_run=bool(options["dry_run"]),
            )
        except (FileNotFoundError, ValueError) as exc:
            raise CommandError(str(exc))

        mode = "DRY-RUN" if summary["dry_run"] else "COMMITTED"
        self.stdout.write(
            f"[{mode}] rows={summary['rows_total']} created={summary['created']} "
            f"updated={summary['updated']} errors={len(summary['errors'])}"
        )
        for err in summary["errors"][:10]:
            self.stderr.write(f"  Row {err['row']}: {err['error']}")
