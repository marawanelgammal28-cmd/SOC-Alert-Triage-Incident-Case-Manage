"""Transparent, deterministic risk scoring for alerts and incident cases."""
from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

# Kept for the existing per-alert risk indicator. Case scoring below uses the
# explicitly requested, separate 0-100 case-risk formula.
SEVERITY_BASE = {
    "info": 5,
    "informational": 5,
    "low": 15,
    "medium": 35,
    "high": 60,
    "critical": 80,
}
EVENT_RISK = {
    "brute_force_ssh": 12,
    "suspicious_powershell": 18,
    "phishing_attachment": 16,
    "port_scan_internal": 8,
    "privilege_escalation": 22,
    "unusual_outbound_dns": 16,
    "benign_admin_script": -18,
    "failed_vpn_login": 7,
}

CASE_SEVERITY_WEIGHT = {"critical": 40, "high": 30, "medium": 15, "low": 5}
DEFAULT_CRITICAL_ASSETS = ("FIN-SRV-01", "DC-01", "DB-PROD-01")


def _severity_value(alert: Mapping[str, Any]) -> str:
    value = str(alert.get("current_severity") or alert.get("severity_hint") or "Medium").strip().casefold()
    return value if value in CASE_SEVERITY_WEIGHT else "medium"


def _normal_text(value: Any) -> str:
    return str(value or "").strip()


def _next_action(priority_tier: str) -> str:
    if priority_tier == "P1 - Critical":
        return "Escalate to the incident lead; validate scope and follow approved containment procedures."
    if priority_tier == "P2 - High":
        return "Prioritize investigation, preserve relevant evidence, and confirm affected assets and accounts."
    if priority_tier == "P3 - Medium":
        return "Review event context, complete false-positive checks, and monitor related activity."
    return "Confirm whether the activity is expected and document the analyst's triage decision."


def calculate_case_risk_score(
    alerts_list: Iterable[Mapping[str, Any]],
    critical_assets: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Calculate case risk using the requested fully explainable 0-100 formula.

    Formula:
      highest severity (Critical 40 / High 30 / Medium 15 / Low 5)
      + 5 per additional alert (maximum +20)
      + 10 when at least two distinct sources are present
      + 15 when any alert is True Positive, or -20 when all are False Positive
      + 15 when any host is in ``critical_assets``.

    The result includes aliases for common callers: ``score`` and
    ``risk_score``; ``breakdown`` and ``risk_breakdown`` both contain the
    human-readable explanation. ``components`` exposes the arithmetic fields.
    """
    records = [dict(item) for item in alerts_list]
    count = len(records)

    if count:
        highest_severity = max(
            (_severity_value(alert) for alert in records),
            key=lambda severity: CASE_SEVERITY_WEIGHT[severity],
        )
        severity_points = CASE_SEVERITY_WEIGHT[highest_severity]
    else:
        highest_severity = "none"
        severity_points = 0

    additional_alert_points = min(20, max(0, count - 1) * 5)
    source_values = {
        _normal_text(alert.get("source")).casefold()
        for alert in records
        if _normal_text(alert.get("source")) and _normal_text(alert.get("source")).casefold() not in {"n/a", "unknown"}
    }
    source_diversity_points = 10 if len(source_values) >= 2 else 0

    classifications = [str(alert.get("classification") or "").strip().casefold() for alert in records]
    if any(value == "true positive" for value in classifications):
        verification_points = 15
        verification_reason = "At least one alert is classified True Positive (+15)."
    elif records and all(value == "false positive" for value in classifications):
        verification_points = -20
        verification_reason = "All alerts are classified False Positive (-20)."
    else:
        verification_points = 0
        verification_reason = "No qualifying analyst verification adjustment (0)."

    assets = list(DEFAULT_CRITICAL_ASSETS if critical_assets is None else critical_assets)
    critical_lookup = {str(asset).strip().casefold() for asset in assets if str(asset).strip()}
    matched_assets = sorted({
        _normal_text(alert.get("host"))
        for alert in records
        if _normal_text(alert.get("host")) and _normal_text(alert.get("host")).casefold() in critical_lookup
    }, key=str.casefold)
    critical_asset_points = 15 if matched_assets else 0

    raw_total = (
        severity_points
        + additional_alert_points
        + source_diversity_points
        + verification_points
        + critical_asset_points
    )
    score = max(0, min(100, raw_total))
    if score >= 75:
        priority_tier = "P1 - Critical"
    elif score >= 50:
        priority_tier = "P2 - High"
    elif score >= 25:
        priority_tier = "P3 - Medium"
    else:
        priority_tier = "P4 - Low"

    severity_label = highest_severity.title() if highest_severity != "none" else "No alerts"
    lines = [
        f"Highest alert severity: {severity_label} (+{severity_points} points).",
        f"Additional alerts: {max(0, count - 1)} × 5 = +{additional_alert_points} points (maximum +20).",
        f"Source/tool diversity: {len(source_values)} distinct source(s) "
        f"({' +10 points' if source_diversity_points else '0 points; fewer than 2 sources'}).",
        verification_reason,
        (
            f"Critical asset match: {', '.join(matched_assets)} (+15 points)."
            if matched_assets
            else f"Critical asset match: none of the configured assets matched (0 points; configured: {', '.join(assets) or 'none'})."
        ),
        f"Raw total: {raw_total}. Final score after clamping to 0–100: {score}/100.",
        f"Priority tier: {priority_tier}.",
    ]
    breakdown_text = "\n".join(lines)
    components = {
        "alert_count": count,
        "highest_severity": severity_label,
        "severity_points": severity_points,
        "additional_alert_points": additional_alert_points,
        "distinct_source_count": len(source_values),
        "source_diversity_points": source_diversity_points,
        "verification_points": verification_points,
        "critical_asset_matches": matched_assets,
        "critical_asset_points": critical_asset_points,
        "raw_total": raw_total,
        "final_score": score,
        "priority_tier": priority_tier,
    }
    return {
        "score": int(score),
        "risk_score": int(score),
        "priority_tier": priority_tier,
        "breakdown": breakdown_text,
        "risk_breakdown": breakdown_text,
        "components": components,
        "next_review_action": _next_action(priority_tier),
    }


def score_alert(alert: Mapping[str, Any], correlated_count: int = 1) -> dict[str, Any]:
    """Legacy, explainable per-alert heuristic retained for compatibility."""
    severity = str(alert.get("current_severity") or alert.get("severity_hint") or "medium").lower()
    base = SEVERITY_BASE.get(severity, SEVERITY_BASE["medium"])
    event_type = str(alert.get("event_type") or "").lower()
    event_adjustment = EVENT_RISK.get(event_type, 5)
    try:
        timestamp_adjustment = 8 if int(alert.get("timestamp_valid") or 0) != 1 else 0
    except (TypeError, ValueError):
        timestamp_adjustment = 8
    correlation_adjustment = min(12, max(0, int(correlated_count) - 1) * 3)
    raw_score = base + event_adjustment + timestamp_adjustment + correlation_adjustment
    score = max(0, min(100, int(raw_score)))
    if score >= 80:
        risk_level = "Critical"
    elif score >= 60:
        risk_level = "High"
    elif score >= 35:
        risk_level = "Medium"
    else:
        risk_level = "Low"
    breakdown = {
        "severity_base": base,
        "event_type_adjustment": event_adjustment,
        "invalid_timestamp_adjustment": timestamp_adjustment,
        "correlation_adjustment": correlation_adjustment,
        "final_score": score,
        "risk_level": risk_level,
    }
    return {"score": score, "risk_level": risk_level, "breakdown": breakdown}


def score_case(alerts: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Backward-compatible case score interface backed by the new formula."""
    records = [dict(item) for item in alerts]
    result = calculate_case_risk_score(records)
    tier_to_level = {
        "P1 - Critical": "Critical",
        "P2 - High": "High",
        "P3 - Medium": "Medium",
        "P4 - Low": "Low",
    }
    return {
        **result,
        "risk_level": tier_to_level[result["priority_tier"]],
        "alert_scores": [score_alert(alert, correlated_count=len(records)) for alert in records],
    }
