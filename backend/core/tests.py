"""Tests for core management commands (schema RLS lockdown)."""

import io
from unittest.mock import MagicMock, patch

from django.core.management import CommandError, call_command
from django.db import connection
from django.test import TestCase


class LockdownPublicSchemaTest(TestCase):
    """Task 2: verify lockdown_public_schema enables RLS idempotently on test DB."""

    def test_enables_rls_on_created_table_idempotent_and_handles_missing_roles(self):
        table_name = "_test_rls_lockdown_probe"
        with connection.cursor() as cursor:
            cursor.execute(f"DROP TABLE IF EXISTS public.{table_name};")
            cursor.execute(f"CREATE TABLE public.{table_name} (id integer PRIMARY KEY);")

        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT rowsecurity FROM pg_tables WHERE schemaname = 'public' AND tablename = %s;",
                    [table_name],
                )
                self.assertFalse(cursor.fetchone()[0])

            out1 = io.StringIO()
            call_command("lockdown_public_schema", stdout=out1)
            msg1 = out1.getvalue().strip()
            self.assertIn("tables_processed=", msg1)
            self.assertIn("rls_enabled=", msg1)
            self.assertNotIn(table_name, msg1)

            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT rowsecurity FROM pg_tables WHERE schemaname = 'public' AND tablename = %s;",
                    [table_name],
                )
                self.assertTrue(cursor.fetchone()[0])

            # Idempotent second run (including with no anon/authenticated roles in local test DB)
            out2 = io.StringIO()
            call_command("lockdown_public_schema", stdout=out2)
            self.assertIn("rls_enabled=", out2.getvalue())

            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT rowsecurity FROM pg_tables WHERE schemaname = 'public' AND tablename = %s;",
                    [table_name],
                )
                self.assertTrue(cursor.fetchone()[0])
        finally:
            with connection.cursor() as cursor:
                cursor.execute(f"DROP TABLE IF EXISTS public.{table_name};")

    def test_skips_non_postgresql_and_fails_loudly_on_unprotected_table(self):
        out_sqlite = io.StringIO()
        with patch.object(connection, "vendor", "sqlite"):
            call_command("lockdown_public_schema", stdout=out_sqlite)
        self.assertIn("skipped", out_sqlite.getvalue().lower())

        fake_cursor = MagicMock()
        fake_cursor.fetchone.side_effect = [(5, 4), (0,)]
        fake_cm = MagicMock()
        fake_cm.__enter__.return_value = fake_cursor
        with patch.object(connection, "cursor", return_value=fake_cm):
            with self.assertRaises(CommandError):
                call_command("lockdown_public_schema", stdout=io.StringIO())
