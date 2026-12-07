"""PDF architecture facade for triage filters, entity pivots, risk and SLA.

The underlying reusable implementations live in filters.py, correlation.py,
and database.py. This module provides a compact interface for coursework
architecture expectations without duplicating business logic.
"""
from __future__ import annotations

from datetime import date, datetime
from typing import Any, Iterable, Mapping

from core.correlation import get_entity_blast_radius
from core.database import calculate_sla_metrics, get_sla_summary
from core.filters import filter_alert_records
from core.scoring import calculate_case_risk_score


def filter_alerts(
    alerts: Iterable[Mapping[str, Any]], *,
    date_from: date | datetime | str | None = None,
    date_to: date | datetime | str | None = None,
    severity: str | None = None,
    host: str | None = None,
    username: str | None = None,
    source_ip: str | None = None,
    classification: str | None = None,
    status: str | None = None,
    keyword: str = "",
) -> list[dict[str, Any]]:
    """Filter alerts by every supported independent criterion."""
    return filter_alert_records(
        alerts, date_from=date_from, date_to=date_to, severity=severity, host=host,
        username=username, source_ip=source_ip, classification=classification,
        status=status, search_text=keyword,
    )


def evaluate_sla(alert: Mapping[str, Any], now: datetime | None = None) -> dict[str, Any]:
    return calculate_sla_metrics(alert, now=now)


__all__ = ["filter_alerts", "filter_alert_records", "get_entity_blast_radius", "calculate_case_risk_score", "evaluate_sla", "get_sla_summary"]
