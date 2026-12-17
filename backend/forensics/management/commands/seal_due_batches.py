"""Seal due per-tenant Merkle batches and upgrade pending OpenTimestamps proofs."""

from django.core.management.base import BaseCommand

from forensics.services import seal_due_batches


class Command(BaseCommand):
    help = (
        "Seal per-tenant Merkle batches when unsealed count >= MERKLE_MIN_BATCH_EVENTS "
        "or oldest unsealed event age >= MERKLE_MAX_AGE_MINUTES, then upgrade pending OTS proofs."
    )

    def add_arguments(self, parser):
        parser.add_argument("--min-events", type=int, default=None, help="Override MERKLE_MIN_BATCH_EVENTS")
        parser.add_argument("--max-age-minutes", type=int, default=None, help="Override MERKLE_MAX_AGE_MINUTES")
        parser.add_argument("--tenant", default=None, help="Optional tenant UUID or slug filter")

    def handle(self, *args, **options):
        counts = seal_due_batches(
            min_events=options["min_events"],
            max_age_minutes=options["max_age_minutes"],
            tenant_filter=options["tenant"],
        )
        self.stdout.write(
            f"tenants_checked={counts['tenants_checked']} "
            f"batches_sealed={counts['batches_sealed']} "
            f"batches_upgraded={counts['batches_upgraded']} "
            f"errors={counts['errors']}"
        )
