"""Transparent, time-bounded alert correlation and entity blast-radius pivots.

Correlation is deterministic and rule-based.  It does not infer hidden links:
alerts are grouped only when they share an explicit host, username, or source IP
and their timestamps fall inside the configured time window.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from core.database import get_alerts, get_cases

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
PIVOTS = (("Host", "host"), ("User", "username"), ("IP", "source_ip"))


def _parse_alert_time(alert: Mapping[str, Any]) -> datetime | None:
    """Parse a valid stored timestamp as an aware UTC datetime."""
    try:
        if int(alert.get("timestamp_valid") or 0) != 1:
            return None
        value = str(alert.get("timestamp") or "").strip()
        if not value:
            return None
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def _entity_value(alert: Mapping[str, Any], field: str) -> str:
    value = str(alert.get(field) or "").strip()
    if not value or value.casefold() in {"n/a", "na", "none", "null", "unknown"}:
        return ""
    return value


def _severity(alerts: Iterable[Mapping[str, Any]]) -> str:
    values = [str(item.get("current_severity") or item.get("severity_hint") or "Medium").strip().title() for item in alerts]
    return max(values, key=lambda value: SEVERITY_RANK.get(value.casefold(), 2), default="Unknown")


def _duration_text(start: datetime, end: datetime) -> str:
    seconds = max(0, int((end - start).total_seconds()))
    minutes = seconds // 60
    if minutes == 0:
        return f"{seconds} seconds" if seconds != 1 else "1 second"
    if minutes < 60:
        return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"
    hours, remaining = divmod(minutes, 60)
    if remaining:
        return f"{hours} hour{'s' if hours != 1 else ''} {remaining} minute{'s' if remaining != 1 else ''}"
    return f"{hours} hour" if hours == 1 else f"{hours} hours"


def find_alert_clusters(
    time_window_minutes: int = 30,
    min_alerts: int = 2,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Find candidate clusters from currently unlinked, timestamp-valid alerts.

    A candidate is generated for each explicit pivot entity (host, user, IP).
    Every candidate's full time span is constrained to ``time_window_minutes``;
    overlapping candidate clusters are allowed when a pivot has multiple
    distinct bursts.  A cluster is never emitted below ``min_alerts``.

    ``db_path`` is an optional test/deployment override; normal app use reads the
    project's default local SQLite database.
    """
    try:
        window = int(time_window_minutes)
        minimum = int(min_alerts)
    except (TypeError, ValueError) as exc:
        raise ValueError("time_window_minutes and min_alerts must be integers") from exc
    if window < 0:
        raise ValueError("time_window_minutes cannot be negative")
    if minimum < 2:
        raise ValueError("min_alerts must be at least 2")

    alerts = get_alerts(db_path, unassigned_only=True)
    timed: list[tuple[dict[str, Any], datetime]] = []
    for alert in alerts:
        parsed = _parse_alert_time(alert)
        if parsed is not None:
            timed.append((alert, parsed))

    candidates: list[dict[str, Any]] = []
    window_seconds = window * 60

    for pivot_type, field in PIVOTS:
        by_value: dict[str, list[tuple[dict[str, Any], datetime]]] = {}
        display_values: dict[str, str] = {}
        for alert, timestamp in timed:
            value = _entity_value(alert, field)
            if not value:
                continue
            key = value.casefold()
            by_value.setdefault(key, []).append((alert, timestamp))
            display_values.setdefault(key, value)

        for normalized_value, entries in by_value.items():
            entries.sort(key=lambda item: (item[1], str(item[0].get("alert_id") or "")))
            # Build all maximal windows whose earliest/latest events fit the cap.
            windows: dict[tuple[str, ...], list[tuple[dict[str, Any], datetime]]] = {}
            for start_index, (_, start_time) in enumerate(entries):
                end_index = start_index
                while end_index + 1 < len(entries) and (entries[end_index + 1][1] - start_time).total_seconds() <= window_seconds:
                    end_index += 1
                group = entries[start_index : end_index + 1]
                if len(group) < minimum:
                    continue
                alert_ids = tuple(sorted({str(item[0].get("alert_id") or "") for item in group if item[0].get("alert_id")}))
                if len(alert_ids) >= minimum:
                    windows[alert_ids] = group

            # Remove strict subsets; retain separate overlapping time bursts.
            id_sets = [set(ids) for ids in windows]
            maximal_ids = [
                ids for ids in windows
                if not any(set(ids) < other for other in id_sets)
            ]
            for alert_ids in maximal_ids:
                group = windows[alert_ids]
                ordered_alerts = [entry[0] for entry in group]
                start_time, end_time = group[0][1], group[-1][1]
                span = _duration_text(start_time, end_time)
                pivot_value = display_values[normalized_value]
                cluster_material = "|".join([pivot_type, normalized_value, *alert_ids])
                cluster_digest = hashlib.sha256(cluster_material.encode("utf-8")).hexdigest()[:12].upper()
                candidates.append({
                    "cluster_id": f"CLU-{cluster_digest}",
                    "pivot_type": pivot_type,
                    "pivot_value": pivot_value,
                    "alert_ids": [str(item.get("alert_id")) for item in ordered_alerts],
                    "alert_count": len(ordered_alerts),
                    "time_span": span,
                    "highest_severity": _severity(ordered_alerts),
                    "correlation_reason": (
                        f"{len(ordered_alerts)} unlinked alerts share {pivot_type} "
                        f"{pivot_value} within {span}"
                    ),
                    "reason": (
                        f"{len(ordered_alerts)} unlinked alerts share {pivot_type} "
                        f"{pivot_value} within {span}"
                    ),
                    # Useful UI/context fields in addition to the required schema.
                    "start_time": start_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "end_time": end_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
                })

    candidates.sort(key=lambda item: (item["start_time"], item["pivot_type"], item["pivot_value"].casefold(), item["cluster_id"]))
    return candidates


def get_entity_blast_radius(
    entity_type: str,
    entity_value: str,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Return alerts, cases, hosts, and users connected to a pivot entity.

    The pivot expands through shared host/user/IP values and case membership
    until no more alerts are discovered.  Values are compared case-insensitively
    and placeholders such as ``N/A`` are never treated as shared entities.
    """
    if not str(entity_value or "").strip():
        raise ValueError("entity_value cannot be blank")
    normalized_type = str(entity_type or "").strip().casefold()
    field_map = {
        "host": "host", "user": "username", "username": "username",
        "ip": "source_ip", "source_ip": "source_ip",
    }
    if normalized_type not in field_map:
        raise ValueError("entity_type must be one of: host, user, username, ip, source_ip")
    pivot_field = field_map[normalized_type]
    pivot_value = str(entity_value).strip()

    all_alerts = get_alerts(db_path)
    by_id = {str(alert.get("alert_id")): alert for alert in all_alerts if alert.get("alert_id")}
    matched_ids = {
        alert_id for alert_id, alert in by_id.items()
        if _entity_value(alert, pivot_field).casefold() == pivot_value.casefold()
    }

    if not matched_ids:
        return {
            "entity_type": "User" if pivot_field == "username" else ("IP" if pivot_field == "source_ip" else "Host"),
            "entity_value": pivot_value,
            "alerts": [],
            "alert_ids": [],
            "cases": [],
            "related_hosts": [],
            "related_users": [],
            "related_source_ips": [],
        }

    # Expand to a connected entity/case component. This supports pivoting from
    # a host to its users, then from those users to other hosts and case alerts.
    changed = True
    while changed:
        changed = False
        current_alerts = [by_id[item] for item in matched_ids]
        pivots: dict[str, set[str]] = {field: set() for _, field in PIVOTS}
        case_ids: set[str] = set()
        for alert in current_alerts:
            for _, field in PIVOTS:
                value = _entity_value(alert, field)
                if value:
                    pivots[field].add(value.casefold())
            case_id = str(alert.get("case_id") or "").strip()
            if case_id:
                case_ids.add(case_id)

        for alert_id, alert in by_id.items():
            if alert_id in matched_ids:
                continue
            same_entity = any(
                _entity_value(alert, field).casefold() in values
                for field, values in pivots.items()
                if values and _entity_value(alert, field)
            )
            same_case = str(alert.get("case_id") or "").strip() in case_ids if case_ids else False
            if same_entity or same_case:
                matched_ids.add(alert_id)
                changed = True

    related_alerts = sorted(
        (by_id[item] for item in matched_ids),
        key=lambda alert: (str(alert.get("timestamp") or ""), str(alert.get("alert_id") or "")),
    )
    related_case_ids = sorted({str(alert.get("case_id")) for alert in related_alerts if alert.get("case_id")})
    cases_by_id = {str(case.get("case_id")): case for case in get_cases(db_path)}
    related_cases = [cases_by_id[item] for item in related_case_ids if item in cases_by_id]

    def collect(field: str) -> list[str]:
        values: dict[str, str] = {}
        for alert in related_alerts:
            value = _entity_value(alert, field)
            if value:
                values.setdefault(value.casefold(), value)
        return sorted(values.values(), key=str.casefold)

    label = "User" if pivot_field == "username" else ("IP" if pivot_field == "source_ip" else "Host")
    return {
        "entity_type": label,
        "entity_value": pivot_value,
        "alerts": related_alerts,
        "alert_ids": [str(alert.get("alert_id")) for alert in related_alerts],
        "cases": related_cases,
        "related_hosts": collect("host"),
        "related_users": collect("username"),
        "related_source_ips": collect("source_ip"),
    }


def _nonempty(alert: Mapping[str, Any], field: str) -> str:
    return _entity_value(alert, field).lower()


def _related(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    """Legacy pair rule retained for backwards-compatible reports/tests."""
    left_host, right_host = _nonempty(left, "host"), _nonempty(right, "host")
    left_user, right_user = _nonempty(left, "username"), _nonempty(right, "username")
    left_ip, right_ip = _nonempty(left, "source_ip"), _nonempty(right, "source_ip")
    return bool(
        (left_host and left_user and left_host == right_host and left_user == right_user)
        or (left_user and left_ip and left_user == right_user and left_ip == right_ip)
        or (left_host and left_ip and left_host == right_host and left_ip == right_ip)
    )


def correlate_alerts(alerts: Iterable[Mapping[str, Any]], window_minutes: int = 30) -> list[dict[str, Any]]:
    """Backward-compatible pairwise correlation for an explicitly supplied list.

    The new analyst-facing candidate workflow is ``find_alert_clusters``.
    This older helper remains available to callers that already pass a list.
    """
    candidates: list[tuple[Mapping[str, Any], datetime]] = []
    for alert in alerts:
        parsed = _parse_alert_time(alert)
        if parsed is not None:
            candidates.append((alert, parsed))
    candidates.sort(key=lambda item: item[1])
    parent = list(range(len(candidates)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(first: int, second: int) -> None:
        root_a, root_b = find(first), find(second)
        if root_a != root_b:
            parent[root_b] = root_a

    max_seconds = max(0, int(window_minutes)) * 60
    for i, (left, left_time) in enumerate(candidates):
        for j in range(i + 1, len(candidates)):
            right, right_time = candidates[j]
            if (right_time - left_time).total_seconds() > max_seconds:
                break
            if _related(left, right):
                union(i, j)

    clusters: dict[int, list[tuple[Mapping[str, Any], datetime]]] = {}
    for index, item in enumerate(candidates):
        clusters.setdefault(find(index), []).append(item)

    results: list[dict[str, Any]] = []
    for cluster in clusters.values():
        if len(cluster) < 2:
            continue
        cluster.sort(key=lambda item: item[1])
        cluster_alerts = [dict(item[0]) for item in cluster]
        ids = sorted(str(alert.get("alert_id") or "") for alert in cluster_alerts)
        digest = hashlib.sha1("|".join(ids).encode("utf-8")).hexdigest()[:10].upper()
        hosts = sorted({str(alert.get("host")) for alert in cluster_alerts if alert.get("host") and str(alert.get("host")).casefold() != "n/a"})
        users = sorted({str(alert.get("username")) for alert in cluster_alerts if alert.get("username") and str(alert.get("username")).casefold() != "n/a"})
        event_types = list(dict.fromkeys(str(alert.get("event_type") or "unknown") for alert in cluster_alerts))
        results.append({
            "correlation_id": f"CORR-{digest}",
            "alert_ids": [str(alert.get("alert_id") or "") for alert in cluster_alerts],
            "alert_count": len(cluster_alerts),
            "start_time": cluster[0][1].isoformat(),
            "end_time": cluster[-1][1].isoformat(),
            "hosts": hosts,
            "usernames": users,
            "event_types": event_types,
            "rationale": "Alerts share a host/user or two-field identity match within the configured time window.",
        })
    results.sort(key=lambda item: item["start_time"])
    return results
