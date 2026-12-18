"""
Test Suite 1 — Authentication Module
Tests: User model creation, tenant scoping, RBAC roles, JWT login API,
       registration, profile retrieval, and permission enforcement.

Week 11-12 Scrum Register Requirement:
  "Software testing with Automation Tools & Testing Report"
"""

from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient
from rest_framework import status

from authentication.models import Tenant, User


# ─── Fixtures / Helpers ───────────────────────────────────────────────────────

def make_tenant(name="Test Org", slug="test-org"):
    """Helper: create a Tenant for use in tests."""
    return Tenant.objects.create(name=name, slug=slug, contact_email="admin@test.org")


def make_user(tenant, email="analyst@test.org", role=User.Role.ANALYST, password="SecurePass123!"):
    """Helper: create a User attached to a Tenant."""
    return User.objects.create_user(
        email=email,
        password=password,
        first_name="Test",
        last_name="Analyst",
        role=role,
        tenant=tenant,
    )


# ─── Test Classes ─────────────────────────────────────────────────────────────

class TenantModelTest(TestCase):
    """Unit tests for the Tenant model."""

    def setUp(self):
        self.tenant = make_tenant()

    def test_tenant_creation(self):
        """Tenant should be created with correct fields."""
        self.assertEqual(self.tenant.name, "Test Org")
        self.assertEqual(self.tenant.slug, "test-org")
        self.assertTrue(self.tenant.is_active)

    def test_tenant_str_representation(self):
        """Tenant __str__ should return the tenant name."""
        self.assertEqual(str(self.tenant), "Test Org")

    def test_tenant_has_uuid_primary_key(self):
        """Tenant primary key should be a UUID (not an integer)."""
        self.assertIsNotNone(self.tenant.pk)
        self.assertEqual(len(str(self.tenant.pk)), 36)  # UUID format


class UserModelTest(TestCase):
    """Unit tests for the custom User model and RBAC role properties."""

    def setUp(self):
        self.tenant = make_tenant()
        self.analyst = make_user(self.tenant, email="analyst@test.org", role=User.Role.ANALYST)
        self.admin = make_user(self.tenant, email="admin@test.org", role=User.Role.SYS_ADMIN)
        self.investigator = make_user(self.tenant, email="inv@test.org", role=User.Role.INVESTIGATOR)

    def test_analyst_role_property(self):
        """Analyst user's is_analyst property must return True."""
        self.assertTrue(self.analyst.is_analyst)
        self.assertFalse(self.analyst.is_sys_admin)

    def test_sys_admin_role_property(self):
        """SysAdmin user's is_sys_admin property must return True."""
        self.assertTrue(self.admin.is_sys_admin)
        self.assertFalse(self.admin.is_analyst)

    def test_investigator_role_property(self):
        """Investigator role property must be correct."""
        self.assertTrue(self.investigator.is_investigator)

    def test_user_full_name(self):
        """get_full_name() should return 'First Last' string."""
        self.assertEqual(self.analyst.get_full_name(), "Test Analyst")

    def test_user_str_representation(self):
        """User __str__ includes role and tenant."""
        self.assertIn("ANALYST", str(self.analyst))
        self.assertIn("Test Org", str(self.analyst))

    def test_user_uuid_primary_key(self):
        """User primary key should be a UUID."""
        self.assertEqual(len(str(self.analyst.pk)), 36)

    def test_user_email_is_username_field(self):
        """Email should be the USERNAME_FIELD."""
        self.assertEqual(User.USERNAME_FIELD, "email")

    def test_tenant_scoping(self):
        """Users created under same tenant should share the same tenant FK."""
        self.assertEqual(self.analyst.tenant, self.admin.tenant)
        self.assertEqual(self.analyst.tenant.name, "Test Org")

    def test_password_is_hashed(self):
        """Raw password must NOT be stored — Django should hash it."""
        self.assertNotEqual(self.analyst.password, "SecurePass123!")
        self.assertTrue(self.analyst.password.startswith("argon2"))


class JWTLoginAPITest(TestCase):
    """
    Integration tests for the JWT login endpoint.
    POST /api/auth/login/
    """

    def setUp(self):
        self.client = APIClient()
        self.tenant = make_tenant()
        self.user = make_user(self.tenant, email="login_test@test.org", password="SecurePass123!")
        self.login_url = "/api/auth/login/"

    def test_valid_login_returns_tokens(self):
        """Valid credentials should return 200 with access and refresh tokens."""
        response = self.client.post(self.login_url, {
            "email": "login_test@test.org",
            "password": "SecurePass123!",
        }, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("access", response.data)
        self.assertIn("refresh", response.data)

    def test_valid_login_returns_user_profile(self):
        """Login response should include embedded user profile object."""
        response = self.client.post(self.login_url, {
            "email": "login_test@test.org",
            "password": "SecurePass123!",
        }, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("user", response.data)
        self.assertEqual(response.data["user"]["email"], "login_test@test.org")
        self.assertEqual(response.data["user"]["role"], User.Role.ANALYST)

    def test_invalid_password_returns_401(self):
        """Wrong password should return 401 Unauthorized."""
        response = self.client.post(self.login_url, {
            "email": "login_test@test.org",
            "password": "WrongPassword!",
        }, format="json")
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_nonexistent_user_returns_401(self):
        """Login attempt with unknown email should return 401."""
        response = self.client.post(self.login_url, {
            "email": "ghost@test.org",
            "password": "anything",
        }, format="json")
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_empty_credentials_returns_400(self):
        """Empty request body should return 400 Bad Request."""
        response = self.client.post(self.login_url, {}, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)


class UserProfileAPITest(TestCase):
    """
    Integration tests for the user profile endpoint.
    GET /api/auth/me/
    """

    def setUp(self):
        self.client = APIClient()
        self.tenant = make_tenant()
        self.user = make_user(self.tenant, email="profile_test@test.org")
        self.client.force_authenticate(user=self.user)
        self.profile_url = "/api/auth/me/"

    def test_authenticated_user_can_retrieve_profile(self):
        """Authenticated user should get 200 with their own profile."""
        response = self.client.get(self.profile_url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["email"], "profile_test@test.org")

    def test_unauthenticated_request_returns_401(self):
        """Unauthenticated request to /me/ should return 401."""
        unauthenticated_client = APIClient()
        response = unauthenticated_client.get(self.profile_url)
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_profile_contains_role(self):
        """Profile response must include the user's RBAC role."""
        response = self.client.get(self.profile_url)
        self.assertIn("role", response.data)
        self.assertEqual(response.data["role"], "ANALYST")


class RBACPermissionTest(TestCase):
    """
    Tests for Role-Based Access Control enforcement on API endpoints.
    Verifies that lower-privilege roles cannot access restricted endpoints.
    """

    def setUp(self):
        self.client = APIClient()
        self.tenant = make_tenant()
        self.analyst = make_user(self.tenant, email="a@test.org", role=User.Role.ANALYST)
        self.sys_admin = make_user(self.tenant, email="sa@test.org", role=User.Role.SYS_ADMIN)

    def test_tenant_list_selector_exposes_only_safe_public_fields(self):
        """GET /api/auth/tenants/ is public for login/signup selector and must not leak credentials."""
        self.client.force_authenticate(user=self.analyst)
        response = self.client.get("/api/auth/tenants/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        items = response.data.get("results", response.data)
        self.assertGreaterEqual(len(items), 1)
        for item in items:
            self.assertNotIn("wazuh_api_password", item)
            self.assertNotIn("wazuh_api_user", item)
            self.assertNotIn("wazuh_manager_url", item)
            self.assertNotIn("contact_email", item)

    def test_seed_endpoint_blocked_when_flag_disabled_even_in_debug(self):
        """POST /api/seed/ must return 404 unless ENABLE_SEED_ENDPOINT=True, independent of DEBUG."""
        from django.test import override_settings

        with override_settings(ENABLE_SEED_ENDPOINT=False, DEBUG=False):
            self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_404_NOT_FOUND)

        with override_settings(ENABLE_SEED_ENDPOINT=False, DEBUG=True):
            self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_404_NOT_FOUND)

        with override_settings(ENABLE_SEED_ENDPOINT=True, DEBUG=True):
            self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_401_UNAUTHORIZED)
            self.client.force_authenticate(user=self.analyst)
            self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_403_FORBIDDEN)

    def test_unauthenticated_cannot_access_any_api(self):
        """No token = no access to any protected endpoint."""
        response = self.client.get("/api/auth/me/")
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_playbook_creation_requires_auth_and_sys_admin_role(self):
        """Unauthenticated gets 401, Analyst gets 403, SysAdmin succeeds on POST /api/detection/playbooks/."""
        payload = {
            "name": "Block Malicious IP",
            "trigger_mode": "MANUAL",
            "commands": ["echo blocking {ip}"],
        }
        unauth_resp = self.client.post("/api/detection/playbooks/", payload, format="json")
        self.assertEqual(unauth_resp.status_code, status.HTTP_401_UNAUTHORIZED)

        self.client.force_authenticate(user=self.analyst)
        analyst_resp = self.client.post("/api/detection/playbooks/", payload, format="json")
        self.assertEqual(analyst_resp.status_code, status.HTTP_403_FORBIDDEN)

        self.client.force_authenticate(user=self.sys_admin)
        admin_resp = self.client.post("/api/detection/playbooks/", payload, format="json")
        self.assertEqual(admin_resp.status_code, status.HTTP_201_CREATED)

    def test_wazuh_sync_logs_require_auth_and_sys_admin_role(self):
        """Unauthenticated gets 401, Analyst gets 403, SysAdmin gets 200 on /api/ingestion/sync-logs/."""
        unauth_resp = self.client.get("/api/ingestion/sync-logs/")
        self.assertEqual(unauth_resp.status_code, status.HTTP_401_UNAUTHORIZED)

        self.client.force_authenticate(user=self.analyst)
        analyst_resp = self.client.get("/api/ingestion/sync-logs/")
        self.assertEqual(analyst_resp.status_code, status.HTTP_403_FORBIDDEN)

        self.client.force_authenticate(user=self.sys_admin)
        admin_resp = self.client.get("/api/ingestion/sync-logs/")
        self.assertEqual(admin_resp.status_code, status.HTTP_200_OK)

    def test_unauthenticated_cannot_ingest_suricata_event(self):
        """POST /api/ingestion/suricata/ without credentials must be rejected with 401."""
        response = self.client.post(
            "/api/ingestion/suricata/",
            {"src_ip": "1.2.3.4", "dest_ip": "5.6.7.8"},
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)


class AdminClearanceRegistrationTest(TestCase):
    """Task 4: Verify clearance code gating for SYS_ADMIN and ORG_MANAGER registration."""

    def setUp(self):
        self.client = APIClient()
        self.tenant = make_tenant(name="Existing Org", slug="existing-org")
        self.register_url = "/api/auth/register/"

    def test_sys_admin_registration_rejected_without_clearance(self):
        """SYS_ADMIN registration without valid clearance_code must fail with 400."""
        response = self.client.post(
            self.register_url,
            {
                "email": "badadmin@test.org",
                "full_name": "Bad Admin",
                "password": "StrongPassword123!",
                "role": "SYS_ADMIN",
                "org_id": str(self.tenant.id),
                "clearance_code": "WRONG_CODE",
            },
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("clearance_code", response.data)

    def test_sys_admin_registration_succeeds_with_valid_clearance(self):
        """SYS_ADMIN registration with valid clearance_code succeeds with 201."""
        from django.conf import settings as _unused  # noqa: F401
        from decouple import config

        expected_code = config("CYBERSHIELD_ADMIN_CLEARANCE", default="SECURE_CYBER_SHIELD_2026")
        response = self.client.post(
            self.register_url,
            {
                "email": "goodadmin@test.org",
                "full_name": "Good Admin",
                "password": "StrongPassword123!",
                "role": "SYS_ADMIN",
                "org_id": str(self.tenant.id),
                "clearance_code": expected_code,
            },
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

    def test_org_manager_new_org_succeeds_without_clearance(self):
        """ORG_MANAGER creating a new org via org_name does not need clearance_code."""
        response = self.client.post(
            self.register_url,
            {
                "email": "founder@neworg.org",
                "full_name": "Org Founder",
                "password": "StrongPassword123!",
                "role": "ORG_MANAGER",
                "org_name": "Brand New Security Org",
            },
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

    def test_org_manager_joining_existing_org_requires_clearance(self):
        """ORG_MANAGER without org_name must supply a valid clearance_code."""
        response = self.client.post(
            self.register_url,
            {
                "email": "joinmanager@test.org",
                "full_name": "Join Manager",
                "password": "StrongPassword123!",
                "role": "ORG_MANAGER",
                "org_id": str(self.tenant.id),
            },
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("clearance_code", response.data)


class SeedCredentialsSafetyTest(TestCase):
    """Ensure bootstrap_db.create_seed_data requires DEMO_SEED_PASSWORD and never overwrites passwords."""

    def test_seed_skips_without_env_and_preserves_changed_password(self):
        import io
        import os
        from contextlib import redirect_stdout
        from unittest.mock import patch
        import bootstrap_db

        clean_env = {k: v for k, v in os.environ.items() if k != "DEMO_SEED_PASSWORD"}
        with patch.dict(os.environ, clean_env, clear=True):
            buf_no_pw = io.StringIO()
            with redirect_stdout(buf_no_pw):
                bootstrap_db.create_seed_data()
        self.assertEqual(User.objects.filter(email__endswith="@cybershield.demo").count(), 0)

        pw_initial = "UnitTestSeed!111"
        pw_rotated = "UnitTestRotated!222"
        with patch.dict(os.environ, {"DEMO_SEED_PASSWORD": pw_initial}):
            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                bootstrap_db.create_seed_data()
            self.assertNotIn(pw_initial, buf1.getvalue())

            self.assertEqual(User.objects.filter(email__endswith="@cybershield.demo").count(), 4)
            admin_user = User.objects.get(email="admin@cybershield.demo")
            self.assertTrue(admin_user.check_password(pw_initial))

            # Rotate password and re-run seed: changed password must NOT be overwritten
            admin_user.set_password(pw_rotated)
            admin_user.save()

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                bootstrap_db.create_seed_data()
            self.assertNotIn(pw_initial, buf2.getvalue())

            admin_user.refresh_from_db()
            self.assertTrue(admin_user.check_password(pw_rotated))
            self.assertFalse(admin_user.check_password(pw_initial))


class SeedEndpointHardeningTest(TestCase):
    """Task 4: /api/seed/ requires ENABLE_SEED_ENDPOINT=True and SUPER_ADMIN, returning 404 when off."""

    def setUp(self):
        self.client = APIClient()
        self.tenant = make_tenant(name="Seed Guard Org", slug="seed-guard")
        self.analyst = make_user(self.tenant, email="seed_ana@test.org", role=User.Role.ANALYST)
        self.sys_admin = make_user(self.tenant, email="seed_adm@test.org", role=User.Role.SYS_ADMIN)
        self.super_admin = make_user(self.tenant, email="seed_sa@test.org", role=User.Role.SUPER_ADMIN)

    def test_seed_endpoint_returns_404_when_flag_off_regardless_of_debug(self):
        from django.test import override_settings

        for dbg in (False, True):
            with override_settings(ENABLE_SEED_ENDPOINT=False, DEBUG=dbg):
                self.client.force_authenticate(user=None)
                self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_404_NOT_FOUND)
                self.client.force_authenticate(user=self.super_admin)
                self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_404_NOT_FOUND)

    def test_seed_endpoint_requires_super_admin_when_flag_on(self):
        import os
        from unittest.mock import patch
        from django.test import override_settings

        clean_env = {k: v for k, v in os.environ.items() if k != "DEMO_SEED_PASSWORD"}
        for dbg in (False, True):
            with override_settings(ENABLE_SEED_ENDPOINT=True, DEBUG=dbg), patch.dict(os.environ, clean_env, clear=True):
                self.client.force_authenticate(user=None)
                self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_401_UNAUTHORIZED)
                self.client.force_authenticate(user=self.analyst)
                self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_403_FORBIDDEN)
                self.client.force_authenticate(user=self.sys_admin)
                self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_403_FORBIDDEN)
                self.client.force_authenticate(user=self.super_admin)
                self.assertEqual(self.client.post("/api/seed/").status_code, status.HTTP_200_OK)


class PostDeployCheckScriptTest(TestCase):
    """Task 1: scripts/post_deploy_check.py verifies endpoints with mocked HTTP responses (no network)."""

    @staticmethod
    def _load_module():
        import importlib.util
        from django.conf import settings

        script_path = settings.BASE_DIR.parent / "scripts" / "post_deploy_check.py"
        spec = importlib.util.spec_from_file_location("post_deploy_check", str(script_path))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_post_deploy_checks_pass_and_detect_failures(self):
        import io
        import json
        from contextlib import redirect_stdout
        from email.message import Message
        from unittest.mock import patch

        mod = self._load_module()

        class _FakeResp:
            def __init__(self, status_code: int, payload, headers=None):
                self._status = status_code
                self._body = json.dumps(payload).encode("utf-8")
                msg = Message()
                for k, v in (headers or {}).items():
                    msg[k] = v
                self.headers = msg

            def getcode(self):
                return self._status

            def read(self):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        def make_urlopen(overrides=None):
            ov = overrides or {}

            def _fake_urlopen(req, timeout=60):
                url = req.full_url
                if url.endswith("/api/health/"):
                    return ov.get("health", _FakeResp(200, {"status": "ok"}))
                if url.endswith("/api/health/detail/"):
                    return ov.get("detail", _FakeResp(401, {"detail": "Unauthorized"}))
                if url.endswith("/api/seed/"):
                    return ov.get("seed", _FakeResp(404, {"detail": "Not found"}))
                if url.endswith("/api/auth/debug-ip/"):
                    return ov.get("debug_ip", _FakeResp(404, {"detail": "Not found"}))
                if url.endswith("/api/auth/tenants/"):
                    return ov.get(
                        "tenants",
                        _FakeResp(
                            200,
                            {
                                "results": [
                                    {
                                        "id": "t-1",
                                        "name": "Demo",
                                        "slug": "demo",
                                        "industry": "Finance",
                                        "is_active": True,
                                    }
                                ]
                            },
                        ),
                    )
                raise AssertionError(f"Unexpected URL: {url}")

            return _fake_urlopen

        buf_ok = io.StringIO()
        with patch("urllib.request.urlopen", side_effect=make_urlopen()):
            with redirect_stdout(buf_ok):
                rc_ok = mod.run_checks("https://preview.example.invalid", timeout=5)
        self.assertEqual(rc_ok, 0)
        self.assertNotIn("[FAIL]", buf_ok.getvalue())

        # Failure conditions: extra field in /api/health/, 200 on debug-ip, "password" header
        buf_fail = io.StringIO()
        bad_overrides = {
            "health": _FakeResp(200, {"status": "ok", "model": {"loaded": True}}),
            "debug_ip": _FakeResp(200, {"remote_addr": "1.2.3.4"}, headers={"X-Leak": "password-hint"}),
        }
        with patch("urllib.request.urlopen", side_effect=make_urlopen(bad_overrides)):
            with redirect_stdout(buf_fail):
                rc_fail = mod.run_checks("https://preview.example.invalid", timeout=5)
        self.assertEqual(rc_fail, 1)
        self.assertIn("[FAIL] GET /api/health/", buf_fail.getvalue())
        self.assertIn("[FAIL] GET /api/auth/debug-ip/", buf_fail.getvalue())
        self.assertIn("[FAIL] Response headers free of 'password'", buf_fail.getvalue())


class EmailServiceTests(TestCase):
    """Task 2: HTTPS email_service (brevo mocked requests.post & console logging safety)."""

    def test_brevo_success_failure_timeout_and_no_secret_or_otp_in_logs(self):
        import os
        from unittest.mock import MagicMock, patch
        import requests
        from authentication.email_service import send_email

        fake_key = "brevo-test-key-never-log"
        secret_otp = "482913"
        env = {
            "EMAIL_PROVIDER": "brevo",
            "BREVO_API_KEY": fake_key,
            "EMAIL_FROM_ADDRESS": "sec@example.org",
            "EMAIL_FROM_NAME": "CyberShield",
        }

        ok_resp = MagicMock(status_code=201)
        with patch.dict(os.environ, env), patch("authentication.email_service.requests.post", return_value=ok_resp) as mock_post:
            with self.assertLogs("cybershield.auth.email", level="INFO") as logs_ok:
                self.assertTrue(send_email("u@example.org", "Reset Code", f"Code: {secret_otp}"))
        mock_post.assert_called_once()
        _, kwargs = mock_post.call_args
        self.assertEqual(kwargs["headers"]["api-key"], fake_key)
        self.assertEqual(kwargs["timeout"], 10)
        self.assertNotIn(fake_key, "\n".join(logs_ok.output))
        self.assertNotIn(secret_otp, "\n".join(logs_ok.output))

        fail_resp = MagicMock(status_code=401)
        with patch.dict(os.environ, env), patch("authentication.email_service.requests.post", return_value=fail_resp):
            with self.assertLogs("cybershield.auth.email", level="INFO") as logs_fail:
                self.assertFalse(send_email("u@example.org", "Reset Code", f"Code: {secret_otp}"))
        self.assertNotIn(fake_key, "\n".join(logs_fail.output))
        self.assertNotIn(secret_otp, "\n".join(logs_fail.output))

        with patch.dict(os.environ, env), patch(
            "authentication.email_service.requests.post",
            side_effect=requests.Timeout("timed out"),
        ):
            with self.assertLogs("cybershield.auth.email", level="INFO") as logs_to:
                self.assertFalse(send_email("u@example.org", "Reset Code", f"Code: {secret_otp}"))
        self.assertNotIn(fake_key, "\n".join(logs_to.output))
        self.assertNotIn(secret_otp, "\n".join(logs_to.output))

        # Console provider logs only recipient & subject, never body/OTP
        from django.test import override_settings

        with patch.dict(os.environ, {"EMAIL_PROVIDER": "console"}), override_settings(DEBUG=False):
            with self.assertLogs("cybershield.auth.email", level="INFO") as logs_con:
                self.assertTrue(send_email("u@example.org", "Reset Code", f"Code: {secret_otp}"))
        self.assertNotIn(secret_otp, "\n".join(logs_con.output))


class PasswordResetOTPTests(TestCase):
    """Task 3 & 5: OTP generation, hashing, expiry, single-use, lockout, throttling, and demo refusal."""

    def setUp(self):
        from django.core.cache import cache

        cache.clear()
        self.client = APIClient()
        self.tenant = make_tenant(name="Reset Org", slug="reset-org")
        self.user = make_user(
            self.tenant,
            email="operator@firm.example.com",
            role=User.Role.ANALYST,
        )
        self.demo_user = make_user(
            self.tenant,
            email="analyst@cybershield.demo",
            role=User.Role.ANALYST,
        )
        self.req_url = "/api/auth/password-reset/request/"
        self.confirm_url = "/api/auth/password-reset/confirm/"

    def tearDown(self):
        from django.core.cache import cache

        cache.clear()

    def _request_capturing_otp(self, email, remote_addr="198.51.100.10"):
        import re
        from unittest.mock import patch

        captured = []

        def fake_send(to, subject, text):
            m = re.search(r"\b(\d{6})\b", text)
            if m:
                captured.append(m.group(1))
            return True

        with patch("authentication.views.send_email", side_effect=fake_send):
            resp = self.client.post(
                self.req_url,
                {"email": email},
                format="json",
                REMOTE_ADDR=remote_addr,
            )
        return resp, (captured[0] if captured else None)

    def test_generic_response_hashed_storage_and_single_use_reset(self):
        from authentication.models import PasswordResetOTP

        r_unknown, otp_u = self._request_capturing_otp("nobody@firm.example.com", "198.51.100.1")
        r_known, otp = self._request_capturing_otp(self.user.email, "198.51.100.2")

        self.assertEqual(r_unknown.status_code, status.HTTP_200_OK)
        self.assertEqual(r_known.status_code, status.HTTP_200_OK)
        self.assertEqual(r_unknown.data, r_known.data)
        self.assertIsNone(otp_u)
        self.assertIsNotNone(otp)
        self.assertEqual(len(otp), 6)

        record = PasswordResetOTP.objects.get(user=self.user)
        self.assertNotEqual(record.otp_hash, otp)
        self.assertNotIn(otp, record.otp_hash)

        # Password validators enforced (numeric-only / <10 chars rejected with 400)
        r_weak = self.client.post(
            self.confirm_url,
            {"email": self.user.email, "otp": otp, "new_password": "short"},
            format="json",
        )
        self.assertEqual(r_weak.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("new_password", r_weak.data)

        # Valid strong password resets and marks OTP used
        new_pw = "CorrectHorseBattery!2026"
        r_ok = self.client.post(
            self.confirm_url,
            {"email": self.user.email, "otp": otp, "new_password": new_pw},
            format="json",
        )
        self.assertEqual(r_ok.status_code, status.HTTP_200_OK)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(new_pw))

        # Single use: replay of exact same OTP fails cleanly
        r_replay = self.client.post(
            self.confirm_url,
            {"email": self.user.email, "otp": otp, "new_password": "AnotherStrongPass!2026"},
            format="json",
        )
        self.assertEqual(r_replay.status_code, status.HTTP_400_BAD_REQUEST)

    def test_expiry_wrong_otp_and_five_attempt_lockout(self):
        from datetime import timedelta
        from authentication.models import PasswordResetOTP

        _, otp1 = self._request_capturing_otp(self.user.email, "198.51.100.3")
        record1 = PasswordResetOTP.objects.get(user=self.user, is_invalidated=False)
        record1.expires_at = record1.created_at - timedelta(minutes=1)
        record1.save(update_fields=["expires_at"])

        r_exp = self.client.post(
            self.confirm_url,
            {"email": self.user.email, "otp": otp1, "new_password": "ValidStrongPass!2026"},
            format="json",
        )
        self.assertEqual(r_exp.status_code, status.HTTP_400_BAD_REQUEST)

        # Request fresh OTP (invalidates old), send 5 wrong guesses -> locked even for real OTP
        _, otp2 = self._request_capturing_otp(self.user.email, "198.51.100.4")
        wrong = "000000" if otp2 != "000000" else "999999"
        for _ in range(5):
            r_bad = self.client.post(
                self.confirm_url,
                {"email": self.user.email, "otp": wrong, "new_password": "ValidStrongPass!2026"},
                format="json",
            )
            self.assertEqual(r_bad.status_code, status.HTTP_400_BAD_REQUEST)

        r_locked = self.client.post(
            self.confirm_url,
            {"email": self.user.email, "otp": otp2, "new_password": "ValidStrongPass!2026"},
            format="json",
        )
        self.assertEqual(r_locked.status_code, status.HTTP_400_BAD_REQUEST)

    def test_demo_domain_refused_and_throttles_enforce_429(self):
        from django.core.cache import cache
        from authentication.models import PasswordResetOTP

        r_demo, otp_demo = self._request_capturing_otp(self.demo_user.email, "198.51.100.5")
        self.assertEqual(r_demo.status_code, status.HTTP_200_OK)
        self.assertIsNone(otp_demo)
        self.assertEqual(PasswordResetOTP.objects.filter(user=self.demo_user).count(), 0)
        self.assertEqual(
            self.client.post(
                self.confirm_url,
                {"email": self.demo_user.email, "otp": "123456", "new_password": "ValidStrongPass!2026"},
                format="json",
            ).status_code,
            status.HTTP_400_BAD_REQUEST,
        )

        # Per-IP limit: 3 allowed, 4th blocked with 429 even across distinct emails
        cache.clear()
        for i in range(3):
            r, _ = self._request_capturing_otp(f"u{i}@firm.example.com", "198.51.100.20")
            self.assertEqual(r.status_code, status.HTTP_200_OK)
        r_ip_429, _ = self._request_capturing_otp("u3@firm.example.com", "198.51.100.20")
        self.assertEqual(r_ip_429.status_code, status.HTTP_429_TOO_MANY_REQUESTS)

        # Per-email limit: 3 allowed across rotated IPs, 4th blocked with 429
        cache.clear()
        for i in range(3):
            r, _ = self._request_capturing_otp(self.user.email, f"198.51.100.{30 + i}")
            self.assertEqual(r.status_code, status.HTTP_200_OK)
        r_email_429, _ = self._request_capturing_otp(self.user.email, "198.51.100.99")
        self.assertEqual(r_email_429.status_code, status.HTTP_429_TOO_MANY_REQUESTS)

    def test_password_reset_blacklists_existing_refresh_token(self):
        from rest_framework_simplejwt.tokens import RefreshToken

        refresh = RefreshToken.for_user(self.user)
        old_refresh = str(refresh)

        _, otp = self._request_capturing_otp(self.user.email, "198.51.100.40")
        self.assertIsNotNone(otp)
        r_confirm = self.client.post(
            self.confirm_url,
            {
                "email": self.user.email,
                "otp": otp,
                "new_password": "RotatedStrongPassword!2026",
            },
            format="json",
        )
        self.assertEqual(r_confirm.status_code, status.HTTP_200_OK)

        # Old refresh token issued prior to reset must be rejected after blacklisting
        r_refresh = self.client.post(
            "/api/auth/refresh/",
            {"refresh": old_refresh},
            format="json",
        )
        self.assertEqual(r_refresh.status_code, status.HTTP_401_UNAUTHORIZED)
