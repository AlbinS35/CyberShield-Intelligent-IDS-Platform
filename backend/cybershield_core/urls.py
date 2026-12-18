"""
CyberShield — Root URL Configuration
Maps all API endpoints, WebSocket routes, and documentation endpoints.
Includes normalized tbl_-schema routes from the core app.
"""

from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static
from django.http import HttpResponse, HttpResponseRedirect
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView, SpectacularRedocView
from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from authentication.permissions import IsSuperAdmin
from detection.enforcement_views import IsOrgManagerOrSysAdmin
from detection.views import AlertSourceInfoView, AssetRiskAnalyticsView
from forensics.views import AlertEscalateToCaseView

from core.urls import (
    core_urlpatterns,
    telemetry_urlpatterns,
    forensic_case_urlpatterns,
    asset_urlpatterns,
    containment_urlpatterns,
)

def api_root(_request):
    frontend_url = getattr(settings, "CORS_ALLOWED_ORIGINS", ["http://127.0.0.1:5173"])[-1]
    return HttpResponseRedirect(frontend_url)


def favicon(_request):
    return HttpResponse(status=204)


def _collect_health_components():
    from django.core.cache import cache
    from django.db import connection
    from cybershield_core.cache_backend import ResilientRedisCache
    from detection.core_ml.inference import classifier

    try:
        connection.ensure_connection()
        db_status = "ok"
    except Exception:
        db_status = "error"

    if isinstance(cache, ResilientRedisCache):
        if cache._circuit_is_open():
            cache_status = {"backend": "redis", "status": "degraded"}
        else:
            try:
                cache.get("__cybershield_health__")
                degraded = cache._circuit_is_open()
                cache_status = {
                    "backend": "redis",
                    "status": "degraded" if degraded else "ok",
                }
            except Exception:
                cache_status = {"backend": "redis", "status": "degraded"}
    else:
        backend_name = type(cache).__name__.lower()
        cache_status = {
            "backend": "locmem" if "locmem" in backend_name else backend_name,
            "status": "ok",
        }

    model_status = classifier.get_health_status()
    stage2 = model_status.get("stage2") or {}
    stage2_degraded = (
        stage2.get("mode", "off") != "off"
        and (not stage2.get("loaded") or not stage2.get("hash_ok"))
    )
    overall = (
        "ok"
        if (
            db_status == "ok"
            and model_status.get("loaded")
            and model_status.get("hash_ok")
            and cache_status.get("status") == "ok"
            and not stage2_degraded
        )
        else "degraded"
    )
    return overall, db_status, cache_status, model_status


def health_check(_request):
    """Public Render health check endpoint — minimal status only (no internals)."""
    from django.http import JsonResponse

    overall, _db_status, _cache_status, _model_status = _collect_health_components()
    return JsonResponse({"status": overall})


class HealthDetailView(APIView):
    """GET /api/health/detail/ — detailed model, Stage 2, cache, and version diagnostics."""

    permission_classes = [permissions.IsAuthenticated, IsOrgManagerOrSysAdmin]

    def get(self, request):
        overall, db_status, cache_status, model_status = _collect_health_components()
        return Response(
            {
                "status": overall,
                "db": db_status,
                "cache": cache_status,
                "model": model_status,
                "version": model_status.get("version"),
                "runtime_sklearn_version": model_status.get("runtime_sklearn_version"),
                "trained_sklearn_version": model_status.get("trained_sklearn_version"),
                "sklearn_version_match": bool(model_status.get("sklearn_version_match")),
            }
        )


class TriggerSeedView(APIView):
    """Restricted seed helper: POST only, returns 404 unless ENABLE_SEED_ENDPOINT=True, SUPER_ADMIN only."""
    permission_classes = [permissions.IsAuthenticated, IsSuperAdmin]

    def dispatch(self, request, *args, **kwargs):
        if not getattr(settings, "ENABLE_SEED_ENDPOINT", False):
            return HttpResponse("Not found.", status=404)
        return super().dispatch(request, *args, **kwargs)

    def post(self, request):
        try:
            import bootstrap_db
            bootstrap_db.create_seed_data()
            return Response(
                {"detail": "Seed data generated successfully."},
                status=status.HTTP_200_OK,
            )
        except Exception:
            return Response(
                {"detail": "Error generating seed data."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

urlpatterns = [
    path("", api_root, name="api-root"),
    path("favicon.ico", favicon, name="favicon"),
    path("api/health/", health_check, name="health-check"),
    path("api/health/detail/", HealthDetailView.as_view(), name="health-detail"),
    path("api/seed/", TriggerSeedView.as_view(), name="trigger-seed"),

    # ─── Django Admin ────────────────────────────────────────────────────────
    path("admin/", admin.site.urls),

    # ─── Authentication & User Management ───────────────────────────────────
    path("api/auth/", include("authentication.urls")),

    # ─── Core App: tbl_-schema management console ────────────────────────────
    # POST /api/core/auth/login/       → JWT from tbl_login
    # GET  /api/core/organizations/    → Org list
    # GET  /api/core/users/            → CoreUser list
    # GET  /api/core/logins/           → Login credential list
    path("api/core/", include((core_urlpatterns, "core"), namespace="core")),

    # ─── Telemetry Ingestion ─────────────────────────────────────────────────
    # GET  /api/telemetry/             → paginated network event log
    # POST /api/telemetry/             → ingest event (SHA-256 auto-sealed)
    # GET  /api/telemetry/<id>/        → event detail
    # GET  /api/telemetry/<id>/verify/ → tamper-seal re-verification
    path("api/telemetry/", include((telemetry_urlpatterns, "telemetry"), namespace="telemetry")),

    # ─── Infrastructure Asset Register ───────────────────────────────────────
    # GET  /api/assets/                → asset register list
    # POST /api/assets/                → register new asset
    # GET  /api/assets/<id>/           → asset detail
    # PUT  /api/assets/<id>/           → update asset
    path("api/assets/", include((asset_urlpatterns, "assets"), namespace="assets")),

    # ─── Containment Action Log ───────────────────────────────────────────────
    # GET  /api/containment/           → playbook execution log
    # POST /api/containment/           → log new containment action
    path("api/containment/", include((containment_urlpatterns, "containment"), namespace="containment")),

    # ─── Forensics (core tbl_forensic_case + advanced forensics app) ─────────
    # Core normalized endpoints:
    #   GET/POST /api/forensics/cases/        → ForensicCase CRUD (tbl_forensic_case)
    #   GET/PUT  /api/forensics/cases/<id>/   → Case detail
    # path("api/forensics/", include((forensic_case_urlpatterns, "core-forensics"), namespace="core-forensics")),
    # Full forensics app (evidence, timelines, chain-of-custody):
    path("api/forensics/", include("forensics.urls")),

    # ─── Threat Ingestion & Alert Management ────────────────────────────────
    path("api/ingestion/", include("ingestion.urls")),

    # ─── AI/ML Detection & Incident Management ──────────────────────────────
    path("api/alerts/<uuid:pk>/escalate/", AlertEscalateToCaseView.as_view(), name="alert-escalate-case"),
    path("api/alerts/<uuid:pk>/source-info/", AlertSourceInfoView.as_view(), name="alert-source-info"),
    path("api/analytics/asset-risk/", AssetRiskAnalyticsView.as_view(), name="analytics-asset-risk"),
    path("api/detection/", include("detection.urls")),
    path("api/agent/", include("detection.agent_urls")),

    # ─── OpenAPI Documentation ───────────────────────────────────────────────
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/",   SpectacularSwaggerView.as_view(url_name="schema"), name="swagger-ui"),
    path("api/redoc/",  SpectacularRedocView.as_view(url_name="schema"),   name="redoc"),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
    urlpatterns += static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)
