"""
Run a Redis Streams consumer-group worker for decoupled telemetry ingestion.

Usage:
    python manage.py run_stream_worker
    python manage.py run_stream_worker --consumer worker-1 --batch-size 100 --drain-once
"""

from django.core.management.base import BaseCommand

from ingestion.streams import claim_stale_pending, consume_stream_batch


class Command(BaseCommand):
    help = "Consume telemetry batches from CyberShield Redis Streams consumer group."

    def add_arguments(self, parser):
        parser.add_argument("--consumer", type=str, default="stream-worker-1", help="Consumer name inside the group.")
        parser.add_argument("--batch-size", type=int, default=50, help="Messages fetched per XREADGROUP call.")
        parser.add_argument("--block-ms", type=int, default=1000, help="Blocking timeout in milliseconds.")
        parser.add_argument("--max-batches", type=int, default=0, help="Stop after N batches (0 = run continuously).")
        parser.add_argument("--drain-once", action="store_true", help="Drain currently queued batches and exit.")
        parser.add_argument("--claim-idle-ms", type=int, default=60000, help="Reclaim stale pending entries older than N ms.")

    def handle(self, *args, **options):
        consumer = options["consumer"]
        batch_size = max(1, options["batch_size"])
        block_ms = max(0, options["block_ms"])
        max_batches = max(0, options["max_batches"])
        drain_once = options["drain_once"]
        claim_idle_ms = max(1000, options["claim_idle_ms"])

        reclaimed = claim_stale_pending(
            consumer_name=consumer,
            min_idle_ms=claim_idle_ms,
            count=batch_size,
        )
        if reclaimed["consumed"]:
            self.stdout.write(f"Reclaimed stale entries: {reclaimed}")

        batches = 0
        total_processed = reclaimed["processed"]
        try:
            while True:
                effective_block = 10 if drain_once else block_ms
                res = consume_stream_batch(
                    consumer_name=consumer,
                    batch_size=batch_size,
                    block_ms=effective_block,
                )
                batches += 1
                total_processed += res["processed"]

                if res["consumed"]:
                    self.stdout.write(
                        f"[Batch {batches}] consumed={res['consumed']} processed={res['processed']} "
                        f"acked={res['acked']} dup={res['duplicates_skipped']} err={res['errors']}"
                    )

                if drain_once and res["consumed"] == 0:
                    break
                if max_batches and batches >= max_batches:
                    break
        except KeyboardInterrupt:
            self.stdout.write("Stream worker stopped by interrupt.")

        self.stdout.write(self.style.SUCCESS(f"Worker finished: total_processed={total_processed}"))
