"""Forensics Celery tasks for Merkle batch sealing and anchor retries."""

from celery import shared_task


@shared_task(bind=True, max_retries=1)
def seal_merkle_batches(self, tenant_id: str = None):
    """Seal newly chained events into per-tenant MerkleBatches and retry/upgrade OTS anchors."""
    from .services import retry_pending_anchors, seal_all_tenants_merkle_batches, upgrade_pending_batches

    retry_pending_anchors(tenant_filter=tenant_id)
    upgrade_pending_batches(tenant_filter=tenant_id)
    batches = seal_all_tenants_merkle_batches(tenant_filter=tenant_id)
    return [
        {
            "batch_id": str(b.id),
            "tenant_id": str(b.tenant_id),
            "batch_seq": b.batch_seq,
            "root_hex": b.root_hex,
            "leaf_count": b.leaf_count,
        }
        for b in batches
    ]
