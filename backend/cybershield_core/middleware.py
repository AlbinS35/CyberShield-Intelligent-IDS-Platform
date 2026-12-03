"""
Audit Log Middleware
Automatically records every state-changing API request to the audit trail.
"""

import json
import logging
from django.utils import timezone
from django.utils.deprecation import MiddlewareMixin

from .ip_utils import get_client_ip

logger = logging.getLogger("cybershield.audit")

AUDIT_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
EXCLUDED_PATHS = {"/api/auth/refresh/", "/api/schema/", "/api/docs/"}
MAX_LOGIN_AUDIT_BODY_BYTES = 16 * 1024  # 16 KB cap for login target inspection


class AuditLogMiddleware(MiddlewareMixin):
    """
    Middleware that logs all write operations (POST/PUT/PATCH/DELETE)
    for compliance and forensic accountability. Logs include:
    - Authenticated user + tenant
    - HTTP method and path
    - Response status code
    - Client IP address
    - Timestamp (UTC)
    """

    def process_request(self, request):
        """Capture login target hints (email / tenant_id) before DRF consumes the body."""
        if request.method == "POST" and request.path.rstrip("/") == "/api/auth/login":
            request._login_target = self._extract_login_target(request)

    def process_response(self, request, response):
        if request.method not in AUDIT_METHODS:
            return response
        if request.path in EXCLUDED_PATHS:
            return response

        user = getattr(request, "user", None)
        user_display = str(user) if user and user.is_authenticated else "anonymous"

        logger.info(
            json.dumps({
                "timestamp": timezone.now().isoformat(),
                "user": user_display,
                "method": request.method,
                "path": request.path,
                "status_code": response.status_code,
                "ip": self._get_client_ip(request),
            })
        )

        # Track failed logins per client IP using Django cache backend
        if request.path.rstrip("/") == "/api/auth/login" and request.method == "POST":
            from django.core.cache import cache
            ip = self._get_client_ip(request)
            cache_key = f"failed_login_attempts_{ip}"

            if response.status_code == 401:
                attempts = cache.get(cache_key, 0) + 1
                cache.set(cache_key, attempts, timeout=300)  # 5-minute sliding window

                if attempts >= 5:
                    target_tenant = self._resolve_login_tenant(request)
                    logger.critical(
                        json.dumps({
                            "event": "BRUTE_FORCE_DETECTED",
                            "timestamp": timezone.now().isoformat(),
                            "ip": ip,
                            "attempts": attempts,
                            "tenant_id": str(target_tenant.id) if target_tenant else None,
                            "is_global": target_tenant is None,
                            "action": "IP_BLOCKED_AUTO",
                        })
                    )
                    from detection.models import IPBlocklist
                    if target_tenant is not None:
                        IPBlocklist.objects.get_or_create(
                            ip_address=ip,
                            tenant=target_tenant,
                            defaults={
                                "is_global": False,
                                "reason": "Auto-contained: 5 failed login attempts in 5 minutes.",
                                "is_active": True,
                            },
                        )
                    else:
                        IPBlocklist.objects.get_or_create(
                            ip_address=ip,
                            tenant=None,
                            defaults={
                                "is_global": True,
                                "reason": "Auto-contained: 5 failed login attempts in 5 minutes (unresolved tenant).",
                                "is_active": True,
                            },
                        )
            elif response.status_code == 200:
                cache.delete(cache_key)

        return response

    @staticmethod
    def _extract_login_target(request) -> dict:
        """Safely extract non-secret tenant routing hints (email, tenant_id) from login payload."""
        email = ""
        tenant_hint = request.META.get("HTTP_X_TENANT_ID", "") or ""
        try:
            raw_len = request.META.get("CONTENT_LENGTH")
            if raw_len:
                try:
                    if int(raw_len) > MAX_LOGIN_AUDIT_BODY_BYTES:
                        return {"email": "", "tenant_id": tenant_hint}
                except (TypeError, ValueError):
                    return {"email": "", "tenant_id": tenant_hint}

            content_type = request.META.get("CONTENT_TYPE", "")
            if "application/json" in content_type:
                body = request.body  # Cached by Django; safe for downstream DRF views
                if body and len(body) <= MAX_LOGIN_AUDIT_BODY_BYTES:
                    payload = json.loads(body.decode("utf-8"))
                    if isinstance(payload, dict):
                        email = str(payload.get("email") or "").strip()
                        if not tenant_hint:
                            tenant_hint = str(
                                payload.get("tenant_id") or payload.get("tenant") or ""
                            ).strip()
            elif request.POST:
                email = str(request.POST.get("email") or "").strip()
                if not tenant_hint:
                    tenant_hint = str(
                        request.POST.get("tenant_id") or request.POST.get("tenant") or ""
                    ).strip()
        except Exception:
            pass
        return {"email": email, "tenant_id": tenant_hint}

    @classmethod
    def _resolve_login_tenant(cls, request):
        """Resolve the Tenant targeted by a failed login; never fall back to Tenant.objects.first()."""
        import uuid as _uuid
        from authentication.models import Tenant, User

        target = getattr(request, "_login_target", None) or cls._extract_login_target(request)
        tenant_hint = str(target.get("tenant_id") or "").strip()
        if tenant_hint:
            try:
                tenant_uuid = _uuid.UUID(tenant_hint)
                tenant = Tenant.objects.filter(id=tenant_uuid, is_active=True).first()
                if tenant is not None:
                    return tenant
            except ValueError:
                pass

        email = str(target.get("email") or "").strip()
        if email:
            targeted_user = (
                User.objects.filter(email__iexact=email)
                .select_related("tenant")
                .first()
            )
            if targeted_user and targeted_user.tenant_id:
                return targeted_user.tenant

        return None

    @staticmethod
    def _get_client_ip(request):
        return get_client_ip(request)
