"""Management command to seal unbatched hash-chained NetworkEvents into per-tenant MerkleBatches."""

from django.core.management.base import BaseCommand
from forensics.services import seal_all_tenants_merkle_batches


class Command(BaseCommand):
    help = "Seal newly hash-chained NetworkEvents per tenant into MerkleBatches (idempotent)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--tenant",
            default=None,
            help="Optional tenant UUID or slug to scope sealing.",
        )

    def handle(self, *args, **options):
        batches = seal_all_tenants_merkle_batches(tenant_filter=options.get("tenant"))
        if not batches:
            self.stdout.write("No new sealed events to batch.")
            return
        for b in batches:
            self.stdout.write(
                f"Tenant {b.tenant_id}: sealed batch #{b.batch_seq} "
                f"(seq {b.first_chain_seq}..{b.last_chain_seq}, {b.leaf_count} leaves, root={b.root_hex[:16]}...)"
            )
