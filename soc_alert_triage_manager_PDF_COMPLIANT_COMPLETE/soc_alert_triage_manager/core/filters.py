"""Reusable, deterministic in-memory alert filtering for the SOC UI."""
from __future__ import annotations

from datetime import date, datetime
from typing import Any, Iterable, Mapping


def _as_date(value: Any) -> date | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value)[:10])
    except (TypeError, ValueError):
        return None


def filter_alert_records(
    alerts: Iterable[Mapping[str, Any]],
    *,
    search_text: str = "",
    host: str | None = None,
    username: str | None = None,
    source_ip: str | None = None,
    severity: str | None = None,
    classification: str | None = None,
    status: str | None = None,
    date_from: date | datetime | str | None = None,
    date_to: date | datetime | str | None = None,
) -> list[dict[str, Any]]:
    """Return alerts matching every supplied criterion.

    Search covers alert ID, event type, source, description, host, username,
    and source IP. Status is an independent exact-match filter. Exact select-box criteria are case-insensitive. Invalid or
    unverified timestamps are excluded only when a date range is active.
    """
    query = str(search_text or "").strip().casefold()
    start = _as_date(date_from)
    end = _as_date(date_to)
    if start and end and start > end:
        start, end = end, start

    exact = {
        "host": host,
        "username": username,
        "source_ip": source_ip,
        "current_severity": severity,
        "classification": classification,
        "status": status,
    }
    output: list[dict[str, Any]] = []
    for source_record in alerts:
        record = dict(source_record)
        if query:
            haystack = " ".join(
                str(record.get(key) or "")
                for key in ("alert_id", "event_type", "source", "description", "host", "username", "source_ip")
            ).casefold()
            if query not in haystack:
                continue
        mismatch = False
        for field, wanted in exact.items():
            if wanted and str(wanted).strip().casefold() != "all":
                if str(record.get(field) or "").strip().casefold() != str(wanted).strip().casefold():
                    mismatch = True
                    break
        if mismatch:
            continue
        if start or end:
            if int(record.get("timestamp_valid") or 0) != 1:
                continue
            parsed = _as_date(record.get("timestamp"))
            if parsed is None or (start and parsed < start) or (end and parsed > end):
                continue
        output.append(record)
    return output
