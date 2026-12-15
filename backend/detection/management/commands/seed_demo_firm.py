"""Seed an isolated, clearly-synthetic [DEMO] CA firm tenant for demos and evaluation."""

from __future__ import annotations

import os
from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone


DEMO_TENANT_NAME = "Demo CA Firm (synthetic data)"
DEMO_TENANT_SLUG = "demo-ca-firm"

DEMO_ROLES = (
    ("demo.analyst@demo-ca-firm.local", "[DEMO] Priya", "Nair", "ANALYST"),
    ("demo.investigator@demo-ca-firm.local", "[DEMO] Arjun", "Menon", "INVESTIGATOR"),
    ("demo.manager@demo-ca-firm.local", "[DEMO] Kavita", "Iyer", "ORG_MANAGER"),
    ("demo.admin@demo-ca-firm.local", "[DEMO]Vikram", "Rao", "SYS_ADMIN"),
)

# 15 fictional CA-firm assets on RFC1918 private addresses
DEMO_ASSETS = (
    ("[DEMO] Tally ERP Server", "10.20.1.10", "02:00:de:01:00:01", "demo-tally-srv", "Server Rack A", "[DEMO] Accounts Head", "CRITICAL"),
    ("[DEMO] Client Tax Vault NAS", "10.20.1.11", "02:00:de:01:00:02", "demo-tax-nas", "Server Rack A", "[DEMO] Managing Partner", "CRITICAL"),
    ("[DEMO] Payroll & TDS DB", "10.20.1.12", "02:00:de:01:00:03", "demo-payroll-db", "Server Rack A", "[DEMO] Payroll Lead", "CRITICAL"),
    ("[DEMO] Audit DMS Portal", "10.20.1.13", "02:00:de:01:00:04", "demo-audit-dms", "Server Rack B", "[DEMO] Audit Partner", "HIGH"),
    ("[DEMO] Edge VPN Gateway", "10.20.1.1", "02:00:de:01:00:05", "demo-vpn-gw", "Network Closet", "[DEMO] IT Admin", "HIGH"),
    ("[DEMO] GST Filing Terminal 01", "10.20.2.10", "02:00:de:02:00:01", "demo-gst-ws01", "Tax Bay 1", "[DEMO] Tax Associate 1", "HIGH"),
    ("[DEMO] GST Filing Terminal 02", "10.20.2.11", "02:00:de:02:00:02", "demo-gst-ws02", "Tax Bay 1", "[DEMO] Tax Associate 2", "MEDIUM"),
    ("[DEMO] Audit Workstation 01", "10.20.2.12", "02:00:de:02:00:03", "demo-aud-ws01", "Audit Floor", "[DEMO] Senior Auditor", "MEDIUM"),
    ("[DEMO] Audit Workstation 02", "10.20.2.13", "02:00:de:02:00:04", "demo-aud-ws02", "Audit Floor", "[DEMO] Article Clerk 1", "MEDIUM"),
    ("[DEMO] Audit Workstation 03", "10.20.2.14", "02:00:de:02:00:05", "demo-aud-ws03", "Audit Floor", "[DEMO] Article Clerk 2", "MEDIUM"),
    ("[DEMO] Billing Desk PC", "10.20.2.15", "02:00:de:02:00:06", "demo-billing-pc", "Front Office", "[DEMO] Billing Clerk", "MEDIUM"),
    ("[DEMO] Partner Laptop 01", "10.20.3.20", "02:00:de:03:00:01", "demo-partner-01", "Partner Cabin", "[DEMO] Senior Partner", "HIGH"),
    ("[DEMO] Reception Kiosk PC", "10.20.3.30", "02:00:de:03:00:02", "demo-reception-pc", "Reception", "[DEMO] Front Desk", "LOW"),
    ("[DEMO] Conference Room Display", "10.20.3.31", "02:00:de:03:00:03", "demo-conf-tv", "Board Room", "[DEMO] Facilities", "LOW"),
    ("[DEMO] Office Multifunction Printer", "10.20.3.40", "02:00:de:03:00:04", "demo-mfp-01", "Print Alcove", "[DEMO] Shared Device", "LOW"),
)


def _build_synthetic_schedule(now):
    """Build 30 days of synthetic alert specs (cron-ordered oldest -> newest)."""
    specs = []

    # 24 routine LOW/MEDIUM alerts spread across days 29..1 ago
    routine_templates = [
        ("192.0.2.14", "10.20.1.13", "WEBATTACK", "MEDIUM", 0.72, "[DEMO] Automated HTTP param probe"),
        ("198.51.100.44", "10.20.1.1", "BRUTEFORCE", "LOW", 0.64, "[DEMO] Low-rate SSH login retries"),
        ("203.0.113.88", "10.20.1.10", "PORTSCAN", "LOW", 0.61, "[DEMO] External TCP port sweep"),
        ("192.0.2.91", "10.20.2.10", "WEBATTACK", "MEDIUM", 0.74, "[DEMO] Suspicious user-agent crawl"),
        ("198.51.100.19", "10.20.1.11", "DOS_DDOS", "MEDIUM", 0.68, "[DEMO] Short UDP packet spike"),
        ("203.0.113.53", "10.20.1.12", "BRUTEFORCE", "LOW", 0.59, "[DEMO] Credential spray attempt"),
    ]
    for i in range(24):
        tpl = routine_templates[i % len(routine_templates)]
        days_ago = 29 - i if i < 24 else 1
        ts = now - timedelta(days=max(days_ago, 1), hours=(i * 3) % 20)
        specs.append({
            "key": f"demo-firm-routine-{i + 1:03d}",
            "ts": ts,
            "source_ip": tpl[0],
            "destination_ip": tpl[1],
            "attack_type": tpl[2],
            "severity": tpl[3],
            "confidence": tpl[4],
            "title": tpl[5],
        })

    # A few DoS and BruteForce bursts from documentation-range IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
    bursts = [
        ("demo-firm-burst-001", now - timedelta(days=5, hours=4), "192.0.2.25", "10.20.1.10", "DOS_DDOS", "CRITICAL", 0.94, "[DEMO] Synthetic SYN flood burst vs Tally ERP"),
        ("demo-firm-burst-002", now - timedelta(days=5, hours=3, minutes=50), "192.0.2.25", "10.20.1.10", "DOS_DDOS", "HIGH", 0.91, "[DEMO] Synthetic HTTP flood burst vs Tally ERP"),
        ("demo-firm-burst-003", now - timedelta(days=3, hours=6), "198.51.100.77", "10.20.1.11", "BRUTEFORCE", "HIGH", 0.89, "[DEMO] Synthetic RDP brute-force burst vs Tax Vault"),
        ("demo-firm-burst-004", now - timedelta(days=3, hours=5, minutes=45), "198.51.100.77", "10.20.1.1", "BRUTEFORCE", "CRITICAL", 0.93, "[DEMO] Synthetic VPN credential stuffing burst"),
        ("demo-firm-burst-005", now - timedelta(days=1, hours=8), "203.0.113.120", "10.20.1.12", "DOS_DDOS", "HIGH", 0.88, "[DEMO] Synthetic connection exhaustion burst vs Payroll DB"),
        ("demo-firm-burst-006", now - timedelta(days=1, hours=2), "203.0.113.120", "10.20.1.13", "BRUTEFORCE", "HIGH", 0.87, "[DEMO] Synthetic portal login brute-force burst"),
    ]
    for key, ts, src, dst, atk, sev, conf, title in bursts:
        specs.append({
            "key": key,
            "ts": ts,
            "source_ip": src,
            "destination_ip": dst,
            "attack_type": atk,
            "severity": sev,
            "confidence": conf,
            "title": title,
        })

    # One internal port scan from an office asset ([DEMO] Reception Kiosk PC -> [DEMO] Tally ERP Server)
    specs.append({
        "key": "demo-firm-internal-scan-001",
        "ts": now - timedelta(hours=6),
        "source_ip": "10.20.3.30",
        "destination_ip": "10.20.1.10",
        "attack_type": "PORTSCAN",
        "severity": "MEDIUM",
        "confidence": 0.84,
        "title": "[DEMO] Internal east-west TCP port scan from Reception Kiosk",
    })

    specs.sort(key=lambda s: s["ts"])
    return specs


class Command(BaseCommand):
    help = "Idempotently seed a synthetic [DEMO] CA firm tenant with valid hash chains and zero containment."

    def handle(self, *args, **options):
        demo_password = os.environ.get("DEMO_SEED_PASSWORD", "").strip()
        if not demo_password:
            raise CommandError(
                "DEMO_SEED_PASSWORD environment variable is required to seed demo data."
            )

        from authentication.models import Tenant, User
        from core.models import NetworkAsset
        from detection.models import Alert
        from detection.tasks import rehash_event_batch
        from ingestion.models import NetworkEvent

        now = timezone.now()

        with transaction.atomic():
            tenant, tenant_created = Tenant.objects.get_or_create(
                slug=DEMO_TENANT_SLUG,
                defaults={"name": DEMO_TENANT_NAME, "is_active": True},
            )
            if tenant.name != DEMO_TENANT_NAME:
                tenant.name = DEMO_TENANT_NAME
                tenant.save(update_fields=["name"])

            users_created = 0
            for email, first_name, last_name, role in DEMO_ROLES:
                clean_first = first_name if first_name.startswith("[DEMO] ") else "[DEMO] Vikram"
                user, u_created = User.objects.get_or_create(
                    email=email,
                    defaults={
                        "first_name": clean_first,
                        "last_name": last_name,
                        "role": role,
                        "tenant": tenant,
                        "is_active": True,
                    },
                )
                if u_created:
                    user.set_password(demo_password)
                    user.save(update_fields=["password"])
                    users_created += 1
                else:
                    changed = []
                    if user.tenant_id != tenant.id:
                        user.tenant = tenant
                        changed.append("tenant")
                    if user.role != role:
                        user.role = role
                        changed.append("role")
                    if changed:
                        user.save(update_fields=changed)

            assets_created = 0
            asset_by_ip = {}
            for name, ip_addr, mac, host, loc, owner, crit in DEMO_ASSETS:
                asset, a_created = NetworkAsset.objects.update_or_create(
                    tenant=tenant,
                    ip_address=ip_addr,
                    defaults={
                        "asset_name": name,
                        "device_label": name,
                        "mac": mac,
                        "hostname": host,
                        "location_label": loc,
                        "owner_name": owner,
                        "criticality": crit,
                        "source": NetworkAsset.Source.MANUAL,
                        "status": NetworkAsset.Status.ONLINE,
                        "last_seen": now,
                    },
                )
                if a_created:
                    assets_created += 1
                asset_by_ip[ip_addr] = asset

            specs = _build_synthetic_schedule(now)
            new_event_ids = []
            alerts_created = 0

            for spec in specs:
                existing_evt = NetworkEvent.objects.filter(
                    tenant=tenant, wazuh_alert_id=spec["key"]
                ).first()
                if existing_evt is not None:
                    continue

                raw_payload = {
                    "synthetic_demo": True,
                    "demo_key": spec["key"],
                    "src_ip": spec["source_ip"],
                    "dest_ip": spec["destination_ip"],
                    "attack_type": spec["attack_type"],
                    "severity": spec["severity"],
                    "timestamp": spec["ts"].isoformat(),
                }
                evt = NetworkEvent.objects.create(
                    tenant=tenant,
                    source_ip=spec["source_ip"],
                    destination_ip=spec["destination_ip"],
                    protocol=NetworkEvent.Protocol.TCP,
                    raw_data=raw_payload,
                    log_hash="",
                    event_source=NetworkEvent.Source.SURICATA,
                    wazuh_alert_id=spec["key"],
                    agent_hostname="[DEMO]-sensor",
                    ml_classification=spec["attack_type"],
                    ml_confidence=spec["confidence"],
                    is_threat=True,
                )
                NetworkEvent.objects.filter(pk=evt.pk).update(ingested_at=spec["ts"])
                new_event_ids.append(str(evt.id))

                dst_asset = asset_by_ip.get(spec["destination_ip"])
                alert = Alert.objects.create(
                    tenant=tenant,
                    network_event=evt,
                    title=spec["title"],
                    description="Synthetic [DEMO] telemetry generated by seed_demo_firm.",
                    severity=spec["severity"],
                    attack_type=spec["attack_type"],
                    source_ip=spec["source_ip"],
                    destination_ip=spec["destination_ip"],
                    affected_asset=dst_asset.asset_name if dst_asset else "",
                    ml_confidence=spec["confidence"],
                    playbook_gated=True,
                )
                Alert.objects.filter(pk=alert.pk).update(created_at=spec["ts"])
                alerts_created += 1

        sealed_count = 0
        if new_event_ids:
            sealed_count = int(rehash_event_batch(new_event_ids) or 0)

        self.stdout.write(
            f"[DEMO] tenant='{tenant.slug}' created={tenant_created} "
            f"users_created={users_created} assets_created={assets_created} "
            f"alerts_created={alerts_created} events_sealed={sealed_count}"
        )
