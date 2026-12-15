"""
Asset-Risk Analytics & Deterministic 7-Day Trend Projection (NumPy only).

Maps Alerts to core.NetworkAsset via destination (victim) IP; unresolved
destination IPs group under "unknown". Risk scores are transparent,
configurable in settings, and normalised 0-100 per tenant.
"""

from __future__ import annotations

import math
from datetime import timedelta
from typing import Any, Dict, List

import numpy as np
from django.conf import settings
from django.utils import timezone

DEFAULT_CRITICALITY_WEIGHTS = {
    "LOW": 0.5,
    "MEDIUM": 1.0,
    "HIGH": 1.5,
    "CRITICAL": 2.0,
}
DEFAULT_SEVERITY_WEIGHTS = {
    "INFO": 0.5,
    "LOW": 1.0,
    "MEDIUM": 2.0,
    "HIGH": 4.0,
    "CRITICAL": 8.0,
}
SEVERITY_KEYS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
PROJECTION_LABEL = "trend-based projection"


def _get_weights() -> tuple[Dict[str, float], Dict[str, float], float]:
    crit_w = dict(DEFAULT_CRITICALITY_WEIGHTS)
    sev_w = dict(DEFAULT_SEVERITY_WEIGHTS)
    half_life = 7.0
    if settings.configured:
        crit_w.update(getattr(settings, "ASSET_RISK_CRITICALITY_WEIGHTS", {}) or {})
        sev_w.update(getattr(settings, "ASSET_RISK_SEVERITY_WEIGHTS", {}) or {})
        try:
            half_life = max(0.5, float(getattr(settings, "ASSET_RISK_DECAY_HALF_LIFE_DAYS", 7.0)))
        except (TypeError, ValueError):
            half_life = 7.0
    return crit_w, sev_w, half_life


def _linear_trend_projection(counts: List[int], horizon: int = 7) -> List[float]:
    """Simple numpy linear-trend extrapolation clamped at >= 0.0."""
    n = len(counts)
    if n == 0 or sum(counts) == 0:
        return [0.0] * horizon
    y = np.asarray(counts, dtype=np.float64)
    if n < 2 or np.allclose(y, y[0]):
        val = max(0.0, round(float(y[-1]), 2))
        return [val] * horizon
    x = np.arange(n, dtype=np.float64)
    slope, intercept = np.polyfit(x, y, 1)
    future_x = np.arange(n, n + horizon, dtype=np.float64)
    preds = np.clip(slope * future_x + intercept, 0.0, None)
    return [round(float(v), 2) for v in preds]


def compute_asset_risk_analytics(tenant, days: int = 30, top_n: int = 10) -> Dict[str, Any]:
    """Compute tenant-isolated per-asset risk scores, daily severity counts, and 7-day projections."""
    from core.models import NetworkAsset
    from detection.models import Alert

    days = max(1, min(365, int(days)))
    crit_weights, sev_weights, half_life_days = _get_weights()

    now = timezone.now()
    today_date = now.date()
    start_date = today_date - timedelta(days=days - 1)
    window_start = now - timedelta(days=days)

    date_axis = [(start_date + timedelta(days=i)).isoformat() for i in range(days)]
    date_to_idx = {d: i for i, d in enumerate(date_axis)}
    proj_dates = [(today_date + timedelta(days=i + 1)).isoformat() for i in range(7)]

    # Latest NetworkAsset per ip_address for this tenant
    assets_by_ip: Dict[str, NetworkAsset] = {}
    for asset in (
        NetworkAsset.objects.filter(tenant=tenant)
        .order_by("ip_address", "-last_seen", "-asset_id")
    ):
        ip_k = str(asset.ip_address or "").strip()
        if ip_k and ip_k not in assets_by_ip:
            assets_by_ip[ip_k] = asset

    alerts_qs = Alert.objects.filter(
        tenant=tenant,
        created_at__gte=window_start,
    ).only("id", "destination_ip", "severity", "created_at")

    # Tenant-wide daily severity series
    overall_daily = [
        {"date": d, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "total": 0}
        for d in date_axis
    ]

    buckets: Dict[str, Dict[str, Any]] = {}
    ln2 = math.log(2.0)

    for al in alerts_qs:
        dest_ip = str(al.destination_ip or "").strip()
        matched_asset = assets_by_ip.get(dest_ip) if dest_ip else None
        if matched_asset is not None:
            b_key = f"asset:{matched_asset.asset_id}"
            label = matched_asset.device_label or matched_asset.asset_name or dest_ip
            crit = str(matched_asset.criticality or "MEDIUM").upper()
            loc = matched_asset.location_label or None
            ip_display = matched_asset.ip_address
        else:
            b_key = "unknown"
            label = "unknown"
            crit = "MEDIUM"
            loc = None
            ip_display = "unknown"

        if b_key not in buckets:
            buckets[b_key] = {
                "asset_key": b_key,
                "asset_id": matched_asset.asset_id if matched_asset is not None else None,
                "asset_label": label,
                "destination_ip": ip_display,
                "location_label": loc,
                "criticality": crit,
                "unresolved_ips": set(),
                "severity_totals": {s: 0 for s in SEVERITY_KEYS},
                "total_alerts": 0,
                "daily_counts": [
                    {"date": d, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "total": 0}
                    for d in date_axis
                ],
                "alert_weighted_sum": 0.0,
            }

        b = buckets[b_key]
        if matched_asset is None and dest_ip:
            b["unresolved_ips"].add(dest_ip)

        sev = str(al.severity or "INFO").upper()
        if sev not in b["severity_totals"]:
            sev = "INFO"

        b["severity_totals"][sev] += 1
        b["total_alerts"] += 1

        age_days = max(0.0, (now - al.created_at).total_seconds() / 86400.0)
        decay = math.exp(-ln2 * (age_days / half_life_days))
        b["alert_weighted_sum"] += float(sev_weights.get(sev, 1.0)) * decay

        day_str = al.created_at.date().isoformat()
        day_idx = date_to_idx.get(day_str)
        if day_idx is not None:
            b["daily_counts"][day_idx][sev] += 1
            b["daily_counts"][day_idx]["total"] += 1
            overall_daily[day_idx][sev] += 1
            overall_daily[day_idx]["total"] += 1

    # Compute raw_score = criticality_weight * sum(severity_weight * recency_decay)
    for b in buckets.values():
        cw = float(crit_weights.get(b["criticality"], 1.0))
        b["raw_score"] = round(cw * b["alert_weighted_sum"], 4)

    max_raw = max((b["raw_score"] for b in buckets.values()), default=0.0)

    ranked: List[Dict[str, Any]] = []
    for b in buckets.values():
        norm_score = round((b["raw_score"] / max_raw) * 100.0, 2) if max_raw > 0.0 else 0.0
        daily_totals = [d["total"] for d in b["daily_counts"]]
        proj_vals = _linear_trend_projection(daily_totals, horizon=7)
        ranked.append({
            "asset_key": b["asset_key"],
            "asset_id": b["asset_id"],
            "asset_label": b["asset_label"],
            "destination_ip": b["destination_ip"],
            "location_label": b["location_label"],
            "criticality": b["criticality"],
            "risk_score": norm_score,
            "raw_score": b["raw_score"],
            "total_alerts": b["total_alerts"],
            "severity_totals": b["severity_totals"],
            "unresolved_ips": sorted(b["unresolved_ips"])[:20],
            "daily_counts": b["daily_counts"],
            "projection_label": PROJECTION_LABEL,
            "trend_projection_7d": [
                {"date": pd_str, "projected_alerts": pv, "label": PROJECTION_LABEL}
                for pd_str, pv in zip(proj_dates, proj_vals)
            ],
        })

    ranked.sort(key=lambda item: (-item["risk_score"], -item["raw_score"], -item["total_alerts"], item["asset_label"]))
    top_assets = ranked[:top_n]

    overall_totals = [d["total"] for d in overall_daily]
    overall_proj = _linear_trend_projection(overall_totals, horizon=7)

    return {
        "days": days,
        "window_start": start_date.isoformat(),
        "window_end": today_date.isoformat(),
        "projection_label": PROJECTION_LABEL,
        "weights": {
            "criticality": crit_weights,
            "severity": sev_weights,
            "decay_half_life_days": half_life_days,
        },
        "asset_count_total": len(ranked),
        "top_assets": top_assets,
        "daily_series": overall_daily,
        "trend_projection_7d": [
            {"date": pd_str, "projected_alerts": pv, "label": PROJECTION_LABEL}
            for pd_str, pv in zip(proj_dates, overall_proj)
        ],
    }
