"""
Management command to lock down PostgreSQL schema `public` against Data API exposure:
  - Enables Row Level Security (RLS) on every table in schema `public`
  - Revokes ALL privileges on tables, sequences, functions (and default privileges
    granted by role `postgres`) from Supabase `anon` and `authenticated` roles if present
  - Fails loudly if any public table still has rowsecurity = false

PostgreSQL-only; no-ops cleanly on non-PostgreSQL backends.
"""

from django.core.management.base import BaseCommand, CommandError
from django.db import connection


_LOCKDOWN_SQL = """
DO $$
DECLARE
    tbl RECORD;
    target_role RECORD;
    has_postgres BOOLEAN;
BEGIN
    -- (a) Enable RLS on every table in schema public
    FOR tbl IN
        SELECT tablename
        FROM pg_tables
        WHERE schemaname = 'public'
    LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY;', tbl.tablename);
    END LOOP;

    -- (b) If Supabase roles exist, revoke all privileges & default privileges
    SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'postgres') INTO has_postgres;
    FOR target_role IN
        SELECT rolname
        FROM pg_roles
        WHERE rolname IN ('anon', 'authenticated')
    LOOP
        EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I;', target_role.rolname);
        EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I;', target_role.rolname);
        EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM %I;', target_role.rolname);

        IF has_postgres THEN
            EXECUTE format(
                'ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE ALL ON TABLES FROM %I;',
                target_role.rolname
            );
            EXECUTE format(
                'ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE ALL ON SEQUENCES FROM %I;',
                target_role.rolname
            );
            EXECUTE format(
                'ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM %I;',
                target_role.rolname
            );
        END IF;
    END LOOP;
END $$;
"""


class Command(BaseCommand):
    help = "Enable RLS on all public schema tables and revoke anon/authenticated Data API privileges."

    def handle(self, *args, **options):
        if connection.vendor != "postgresql":
            self.stdout.write(
                f"lockdown_public_schema: skipped (vendor={connection.vendor}; PostgreSQL required)."
            )
            return

        with connection.cursor() as cursor:
            cursor.execute(_LOCKDOWN_SQL)
            cursor.execute(
                """
                SELECT
                    COUNT(*)::int,
                    COALESCE(SUM(CASE WHEN rowsecurity THEN 1 ELSE 0 END), 0)::int
                FROM pg_tables
                WHERE schemaname = 'public';
                """
            )
            total_tables, rls_enabled = cursor.fetchone()
            cursor.execute(
                "SELECT COUNT(*)::int FROM pg_roles WHERE rolname IN ('anon', 'authenticated');"
            )
            roles_revoked = cursor.fetchone()[0]

        self.stdout.write(
            f"lockdown_public_schema: tables_processed={total_tables} "
            f"rls_enabled={rls_enabled} roles_revoked={roles_revoked}"
        )

        if rls_enabled < total_tables:
            unprotected = total_tables - rls_enabled
            raise CommandError(
                f"lockdown_public_schema verification failed: {unprotected} public table(s) "
                "still have rowsecurity = false."
            )
