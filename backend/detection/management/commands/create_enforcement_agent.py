"""
Create an EnforcementAgent for a tenant and print its raw API key ONCE.
Only the SHA-256 hash is stored in the database.
"""

import secrets

from django.core.management.base import BaseCommand, CommandError

from authentication.models import Tenant
from detection.models import EnforcementAgent


class Command(BaseCommand):
    help = "Register an on-prem EnforcementAgent for a tenant and print its API key once."

    def add_arguments(self, parser):
        parser.add_argument("--tenant", required=True, help="Tenant slug or UUID")
        parser.add_argument("--name", required=True, help="Unique agent name for this tenant")

    def handle(self, *args, **options):
        tenant_ref = options["tenant"].strip()
        name = options["name"].strip()

        tenant = Tenant.objects.filter(slug=tenant_ref).first()
        if tenant is None:
            try:
                tenant = Tenant.objects.filter(id=tenant_ref).first()
            except Exception:
                tenant = None
        if tenant is None:
            raise CommandError(f"Tenant '{tenant_ref}' not found.")

        if EnforcementAgent.objects.filter(tenant=tenant, name=name).exists():
            raise CommandError(f"Agent '{name}' already exists for tenant '{tenant.slug}'.")

        raw_key = secrets.token_urlsafe(32)
        agent = EnforcementAgent.objects.create(
            tenant=tenant,
            name=name,
            api_key_hash=EnforcementAgent.hash_key(raw_key),
            is_active=True,
        )

        self.stdout.write(self.style.SUCCESS(
            f"Created EnforcementAgent '{agent.name}' (id={agent.id}) for tenant '{tenant.slug}'."
        ))
        self.stdout.write("Store this API key securely now — it cannot be recovered later:")
        self.stdout.write(f"CYBERSHIELD_AGENT_KEY={raw_key}")
