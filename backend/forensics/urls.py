"""
Forensics URL Configuration
"""

from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import (
    ForensicCaseViewSet,
    EvidenceViewSet,
    CaseTimelineViewSet,
    EventMerkleProofView,
    VerifyMerkleProofView,
    SealDueMerkleBatchesView,
)

router = DefaultRouter()
router.register("cases", ForensicCaseViewSet, basename="cases")
router.register("evidence", EvidenceViewSet, basename="evidence")
router.register("timeline", CaseTimelineViewSet, basename="timeline")

urlpatterns = [
    path("events/<uuid:event_id>/merkle-proof/", EventMerkleProofView.as_view(), name="event-merkle-proof"),
    path("verify-proof/", VerifyMerkleProofView.as_view(), name="verify-merkle-proof"),
    path("merkle/seal-due/", SealDueMerkleBatchesView.as_view(), name="merkle-seal-due"),
    path("", include(router.urls)),
]
