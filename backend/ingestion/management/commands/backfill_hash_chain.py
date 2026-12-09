"""
Idempotent management command to seal legacy unchained NetworkEvent rows
into the per-tenant SHA-256 cryptographic hash chain.

Usage:
    python manage.py backfill_hash_chain
    python manage.py backfill_hash_chain --tenant-id <uuid> --dry-run
    python manage.py backfill_hash_chain --rechain-mixed
"""

from django.core.management.base import BaseCommand
from django.db import IntegrityError, transaction
from django.db.models import Q

from authentication.models import Tenant
from ingestion.models import NetworkEvent, TenantChainHead
from ingestion.utils import generate_chained_log_hash


class Command(BaseCommand):
    help = "Seal legacy unchained NetworkEvent rows into each tenant's SHA-256 hash chain."

    def add_arguments(self, parser):
        parser.add_argument(
            "--tenant-id",
            type=str,
            default=None,
            help="Optional UUID of a single tenant to backfill.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report how many rows would be sealed without modifying the database.",
        )
        parser.add_argument(
            "--rechain-mixed",
            action="store_true",
            help=(
                "If a tenant already has chained rows alongside older unchained rows, "
                "re-seal the tenant's events cleanly in chronological order."
            ),
        )

    def handle(self, *args, **options):
        tenant_id = options.get("tenant_id")
        dry_run = options.get("dry_run", False)
        rechain_mixed = options.get("rechain_mixed", False)

        tenants = Tenant.objects.all()
        if tenant_id:
            tenants = tenants.filter(id=tenant_id)

        total_updated = 0
        for tenant in tenants:
            try:
                TenantChainHead.objects.get_or_create(tenant=tenant)
            except IntegrityError:
                pass

            with transaction.atomic():
                head = TenantChainHead.objects.select_for_update().get(tenant=tenant)

                unchained_qs = NetworkEvent.objects.filter(tenant=tenant).filter(
                    Q(log_hash="") | Q(chain_seq__isnull=True)
                )
                unchained_count = unchained_qs.count()
                if unchained_count == 0:
                    continue

                has_chained = NetworkEvent.objects.filter(
                    tenant=tenant, chain_seq__isnull=False
                ).exclude(log_hash="").exists()

                if has_chained and rechain_mixed:
                    events = list(
                        NetworkEvent.objects.filter(tenant=tenant).order_by("ingested_at", "id")
                    )
                    prev_hash = "GENESIS_BLOCK"
                    seq = 0
                else:
                    events = list(unchained_qs.order_by("ingested_at", "id"))
                    prev_hash = head.last_hash
                    seq = head.sequence

                if dry_run:
                    self.stdout.write(
                        f"[DRY RUN] Tenant {tenant.slug}: would seal {len(events)} event(s) starting at seq {seq + 1}."
                    )
                    continue

                for event in events:
                    seq += 1
                    event.chain_prev_hash = prev_hash
                    event.chain_seq = seq
                    event.log_hash = generate_chained_log_hash(prev_hash, event.raw_data)
                    prev_hash = event.log_hash

                NetworkEvent.objects.bulk_update(
                    events, ["log_hash", "chain_prev_hash", "chain_seq"], batch_size=200
                )
                head.last_hash = prev_hash
                head.sequence = seq
                head.save(update_fields=["last_hash", "sequence", "updated_at"])

                total_updated += len(events)
                self.stdout.write(
                    self.style.SUCCESS(
                        f"Tenant {tenant.slug}: sealed {len(events)} event(s) (head seq={seq})."
                    )
                )

        if not dry_run:
            self.stdout.write(self.style.SUCCESS(f"Backfill complete: {total_updated} total event(s) sealed."))
