"""
Detection URL Configuration
"""

from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import (
    AlertViewSet, IncidentViewSet, PlaybookViewSet,
    PlaybookExecutionViewSet, IPBlocklistViewSet, MLModelStatsView,
    ComplianceReportViewSet,
)
from .enforcement_views import (
    BlockCommandListView,
    ContainmentModeView,
    EnforcementAgentListView,
    IPAllowlistDeleteView,
    IPAllowlistManageView,
)

router = DefaultRouter()
router.register("alerts", AlertViewSet, basename="alerts")
router.register("incidents", IncidentViewSet, basename="incidents")
router.register("playbooks", PlaybookViewSet, basename="playbooks")
router.register("executions", PlaybookExecutionViewSet, basename="executions")
router.register("blocklist", IPBlocklistViewSet, basename="blocklist")
router.register("compliance-reports", ComplianceReportViewSet, basename="compliance-reports")

urlpatterns = [
    path("", include(router.urls)),
    # GET /api/detection/ml/stats/
    path("ml/stats/", MLModelStatsView.as_view(), name="ml-stats"),
    path("enforcement/mode/", ContainmentModeView.as_view(), name="enforcement-mode"),
    path("enforcement/agents/", EnforcementAgentListView.as_view(), name="enforcement-agents"),
    path("enforcement/commands/", BlockCommandListView.as_view(), name="enforcement-commands"),
    path("enforcement/allowlist/", IPAllowlistManageView.as_view(), name="enforcement-allowlist"),
    path("enforcement/allowlist/<uuid:pk>/", IPAllowlistDeleteView.as_view(), name="enforcement-allowlist-detail"),
]
