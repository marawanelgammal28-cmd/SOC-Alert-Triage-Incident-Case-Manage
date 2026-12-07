"""Case timelines and self-contained investigation report exports.

All reports are built from local SQLite records and local playbook JSON. No
network access or external rendering service is used.
"""
from __future__ import annotations

import csv
import html
import io
import json
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from core.database import (
    get_alerts,
    get_case,
    get_case_alerts,
    get_connection,
    get_notes,
    init_db,
    log_action,
)
from core.scoring import calculate_case_risk_score, score_case

DEFAULT_PLAYBOOK_PATH = Path(__file__).resolve().parents[1] / "knowledge_base" / "mitre_playbooks.json"
if not DEFAULT_PLAYBOOK_PATH.exists():
    DEFAULT_PLAYBOOK_PATH = Path(__file__).resolve().parents[1] / "data" / "mitre_playbooks.json"
WARNING_SECTION_TITLE = "Missing / Unverified Timestamp Records"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _parse_datetime(value: Any) -> datetime | None:
    """Parse a timestamp and return an aware UTC datetime, or None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.upper() in {"MISSING_TIMESTAMP", "NONE", "N/A", "NULL"}:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _timestamp_valid_flag(value: Any) -> bool:
    try:
        return int(value) == 1
    except (TypeError, ValueError):
        return value is True


def _display(value: Any, fallback: str = "Not recorded") -> str:
    if value is None or str(value).strip() == "":
        return fallback
    return str(value)


def _load_playbooks(playbook_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(playbook_path) if playbook_path else DEFAULT_PLAYBOOK_PATH
    if not path.exists():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _case_context(case_id: str, db_path: str | Path | None = None) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    init_db(db_path)
    case = get_case(case_id, db_path)
    if case is None:
        raise ValueError(f"Case not found: {case_id}")
    alerts = get_case_alerts(case_id, db_path)
    notes: list[dict[str, Any]] = list(get_notes("case", case_id, db_path))
    seen_note_ids = {note.get("note_id") for note in notes}
    for alert in alerts:
        for note in get_notes("alert", str(alert.get("alert_id") or ""), db_path):
            if note.get("note_id") not in seen_note_ids:
                notes.append(note)
                seen_note_ids.add(note.get("note_id"))
    notes.sort(key=lambda item: (_parse_datetime(item.get("created_at")) or datetime.min.replace(tzinfo=timezone.utc), int(item.get("note_id") or 0)))
    return case, alerts, notes


def build_case_timeline(case_id: str, db_path: str | Path | None = None) -> dict[str, Any]:
    """Build a single chronological sequence with unverified timestamps isolated.

    Valid alert events and analyst notes are sorted in UTC ascending order.
    Alerts whose database ``timestamp_valid`` flag is false are never forced
    into the chronology; they are retained in a warning section at the top.
    Notes with missing or unparseable ``created_at`` values are placed in the
    same warning section so that no record is silently lost.
    """
    case, alerts, notes = _case_context(case_id, db_path)
    valid_records: list[dict[str, Any]] = []
    unverified_records: list[dict[str, Any]] = []

    for alert in alerts:
        item = {
            "record_type": "alert",
            "timestamp": alert.get("timestamp"),
            "timestamp_valid": int(_timestamp_valid_flag(alert.get("timestamp_valid"))),
            "record_id": alert.get("alert_id"),
            "alert_id": alert.get("alert_id"),
            "summary": _display(alert.get("description"), "Alert description not recorded"),
            "event_type": alert.get("event_type"),
            "severity": alert.get("current_severity") or alert.get("severity_hint"),
            "classification": alert.get("classification"),
            "host": alert.get("host"),
            "username": alert.get("username"),
            "source_ip": alert.get("source_ip"),
            "source": alert.get("source"),
            "mitre_tactic": alert.get("mitre_tactic"),
            "mitre_technique": alert.get("mitre_technique"),
        }
        parsed_time = _parse_datetime(alert.get("timestamp"))
        if _timestamp_valid_flag(alert.get("timestamp_valid")) and parsed_time is not None:
            item["sort_timestamp_utc"] = parsed_time.strftime("%Y-%m-%d %H:%M:%S UTC")
            item["_sort_key"] = parsed_time
            valid_records.append(item)
        else:
            item["timestamp_valid"] = 0
            item["warning"] = "Alert timestamp is missing or unverified; event order cannot be established."
            unverified_records.append(item)

    for note in notes:
        parsed_time = _parse_datetime(note.get("created_at"))
        item = {
            "record_type": "analyst_note",
            "timestamp": note.get("created_at"),
            "timestamp_valid": 1 if parsed_time else 0,
            "record_id": f"NOTE-{note.get('note_id')}",
            "note_id": note.get("note_id"),
            "target_type": note.get("target_type"),
            "target_id": note.get("target_id"),
            "analyst_name": note.get("analyst_name"),
            "summary": note.get("note_text"),
        }
        if parsed_time is not None:
            item["sort_timestamp_utc"] = parsed_time.strftime("%Y-%m-%d %H:%M:%S UTC")
            item["_sort_key"] = parsed_time
            valid_records.append(item)
        else:
            item["warning"] = "Analyst note timestamp is missing or unparseable; event order cannot be established."
            unverified_records.append(item)

    valid_records.sort(key=lambda item: (item["_sort_key"], 0 if item["record_type"] == "alert" else 1, str(item.get("record_id") or "")))
    unverified_records.sort(key=lambda item: (item["record_type"], str(item.get("record_id") or "")))
    for item in valid_records:
        item.pop("_sort_key", None)
    return {
        "case_id": case_id,
        "case_title": case.get("title"),
        "warning_section": {
            "title": WARNING_SECTION_TITLE,
            "count": len(unverified_records),
            "records": unverified_records,
        },
        "timeline": valid_records,
        "chronological_record_count": len(valid_records),
        "total_record_count": len(valid_records) + len(unverified_records),
    }


def _contains_reference(details: Any, references: set[str]) -> bool:
    """Return whether structured audit details refer to this case or its alerts."""
    if isinstance(details, Mapping):
        return any(_contains_reference(value, references) for value in details.values())
    if isinstance(details, (list, tuple, set)):
        return any(_contains_reference(value, references) for value in details)
    if details is None:
        return False
    value = str(details)
    if value in references:
        return True
    try:
        decoded = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        decoded = None
    if decoded is not None and decoded is not details:
        return _contains_reference(decoded, references)
    return any(reference and reference in value for reference in references)


def _get_case_audit_history(
    case_id: str,
    alert_ids: Iterable[str],
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch all audit rows associated with the case or any currently linked alert."""
    references = {str(case_id)} | {str(item) for item in alert_ids if item}
    with closing(get_connection(db_path)) as connection:
        rows = connection.execute(
            "SELECT log_id, timestamp, analyst_name AS actor, action, entity_id AS target_id, details, "
            "old_value, new_value, previous_hash, entry_hash FROM audit_log ORDER BY timestamp, log_id"
        ).fetchall()
    matched: list[dict[str, Any]] = []
    for row in rows:
        record = dict(row)
        if str(record.get("target_id") or "") in references or _contains_reference(record.get("details"), references):
            matched.append(record)
    return matched


def _build_dossier_data(
    case_id: str,
    *,
    db_path: str | Path | None = None,
    actor: str = "SOC Analyst",
    export_action: str,
) -> dict[str, Any]:
    case, alerts, notes = _case_context(case_id, db_path)
    # Log before loading the audit history so the exported dossier includes this export event.
    log_action(
        actor or "SOC Analyst",
        export_action,
        case_id,
        {
            "case_id": case_id,
            "case_title": case.get("title"),
            "linked_alert_count": len(alerts),
            "exported_at": _utc_now(),
        },
        datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        db_path,
    )
    timeline = build_case_timeline(case_id, db_path)
    score = calculate_case_risk_score(alerts)
    risk_score = case.get("risk_score") if case.get("risk_score") is not None else score["risk_score"]
    priority_tier = case.get("priority_tier") or score["priority_tier"]
    risk_breakdown = case.get("risk_breakdown") or score["risk_breakdown"]
    playbooks = _load_playbooks()
    audit_history = _get_case_audit_history(case_id, [str(alert.get("alert_id")) for alert in alerts], db_path)

    severity_counts: dict[str, int] = {}
    for alert in alerts:
        severity = str(alert.get("current_severity") or alert.get("severity_hint") or "Unknown").title()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    valid_times = [
        parsed for alert in alerts
        if _timestamp_valid_flag(alert.get("timestamp_valid"))
        for parsed in [_parse_datetime(alert.get("timestamp"))]
        if parsed is not None
    ]
    executive_summary = {
        "narrative": (
            f"Case {case_id} contains {len(alerts)} linked alert(s) across "
            f"{len({str(a.get('host')) for a in alerts if a.get('host') and str(a.get('host')).casefold() != 'n/a'})} "
            f"distinct host(s). The recorded case risk is {risk_score}/100 ({priority_tier})."
        ),
        "linked_alert_count": len(alerts),
        "severity_counts": severity_counts,
        "affected_host_count": len({str(a.get("host")) for a in alerts if a.get("host") and str(a.get("host")).casefold() not in {"n/a", "unknown"}}),
        "affected_user_count": len({str(a.get("username")) for a in alerts if a.get("username") and str(a.get("username")).casefold() not in {"n/a", "unknown"}}),
        "valid_event_time_range": {
            "start": min(valid_times).strftime("%Y-%m-%d %H:%M:%S UTC") if valid_times else None,
            "end": max(valid_times).strftime("%Y-%m-%d %H:%M:%S UTC") if valid_times else None,
        },
        "unverified_timestamp_record_count": timeline["warning_section"]["count"],
        "business_impact": (
            f"Potential operational exposure involves {len({str(a.get('host')) for a in alerts if a.get('host') and str(a.get('host')).casefold() not in {'n/a', 'unknown'}})} "
            f"host(s) and {len({str(a.get('username')) for a in alerts if a.get('username') and str(a.get('username')).casefold() not in {'n/a', 'unknown'}})} "
            "user account(s). Actual business impact is unconfirmed and requires analyst validation."
        ),
    }
    return {
        "report_metadata": {
            "report_type": "Technical Investigation Dossier",
            "generated_at": _utc_now(),
            "generated_by": actor or "SOC Analyst",
        },
        "case_metadata": {
            "case_id": case_id,
            "title": case.get("title"),
            "owner": case.get("owner"),
            "status": case.get("status"),
            "risk_score": int(risk_score),
            "priority_tier": priority_tier,
            "risk_breakdown": risk_breakdown,
            "created_at": case.get("created_at"),
            "updated_at": case.get("updated_at"),
            "next_review_action": case.get("next_review_action"),
        },
        "executive_summary": executive_summary,
        "linked_alerts": alerts,
        "chronological_timeline": timeline,
        "analyst_investigation_notes": notes,
        "audit_log_history": audit_history,
        "playbook_recommendations": {
            str(event_type): playbooks.get(str(event_type), {})
            for event_type in dict.fromkeys(str(alert.get("event_type") or "") for alert in alerts)
            if str(event_type)
        },
    }


def _md_cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _markdown_timeline(timeline: Mapping[str, Any]) -> list[str]:
    lines: list[str] = []
    warning = timeline.get("warning_section", {})
    lines.extend([f"## {WARNING_SECTION_TITLE}", ""])
    warning_records = warning.get("records", [])
    if warning_records:
        for record in warning_records:
            lines.append(
                f"- **{_md_cell(record.get('record_id'))}** ({_md_cell(record.get('record_type'))}) — "
                f"timestamp: `{_md_cell(record.get('timestamp') or 'MISSING_TIMESTAMP')}` — "
                f"{_md_cell(record.get('warning'))}"
            )
            if record.get("summary"):
                lines.append(f"  - {_md_cell(record.get('summary'))}")
    else:
        lines.append("No missing or unverified timestamp records.")
    lines.extend(["", "## Chronological Timeline", ""])
    valid_records = timeline.get("timeline", [])
    if not valid_records:
        lines.append("No timestamp-verified timeline records.")
    else:
        for record in valid_records:
            if record.get("record_type") == "alert":
                detail = (
                    f"Alert `{record.get('alert_id')}` · {record.get('event_type')} · "
                    f"{record.get('severity')} · host {record.get('host')} · user {record.get('username')}"
                )
            else:
                detail = (
                    f"Analyst note by {record.get('analyst_name') or 'Analyst'} "
                    f"for {record.get('target_type')} `{record.get('target_id')}`: {record.get('summary')}"
                )
            lines.append(f"- **{_md_cell(record.get('timestamp'))}** — {_md_cell(detail)}")
    return lines


def export_technical_dossier_md(
    case_id: str,
    db_path: str | Path | None = None,
    actor: str = "SOC Analyst",
) -> str:
    """Export a Markdown technical dossier and log the export action."""
    dossier = _build_dossier_data(
        case_id, db_path=db_path, actor=actor, export_action="EXPORT_TECHNICAL_DOSSIER_MD"
    )
    case = dossier["case_metadata"]
    summary = dossier["executive_summary"]
    alerts = dossier["linked_alerts"]
    lines = [
        f"# Technical Investigation Dossier: {_md_cell(case.get('title') or case_id)}",
        "",
        f"- **Case ID:** `{case_id}`",
        f"- **Owner:** {_md_cell(case.get('owner') or 'Unassigned')}",
        f"- **Status:** {_md_cell(case.get('status') or 'Unknown')}",
        f"- **Risk score:** {case.get('risk_score')}/100 — {_md_cell(case.get('priority_tier'))}",
        f"- **Generated:** {_md_cell(dossier['report_metadata']['generated_at'])}",
        "",
        "## Case Metadata",
        "",
        f"- **Created:** {_md_cell(case.get('created_at'))}",
        f"- **Last updated:** {_md_cell(case.get('updated_at'))}",
        f"- **Next Review Action:** {_md_cell(case.get('next_review_action'))}",
        "",
        "## Risk Score + Point Breakdown",
        "",
        f"```text\n{case.get('risk_breakdown') or 'No risk breakdown stored.'}\n```",
        "",
        "## Executive Summary",
        "",
        summary["narrative"],
        f"- Linked alerts: {summary['linked_alert_count']}",
        f"- Severity counts: {_md_cell(json.dumps(summary['severity_counts'], ensure_ascii=False, sort_keys=True))}",
        f"- Affected hosts: {summary['affected_host_count']}",
        f"- Affected users: {summary['affected_user_count']}",
        f"- Unverified timestamp records: {summary['unverified_timestamp_record_count']}",
        "",
        "## Linked Alerts",
        "",
        "| Alert ID | Timestamp | Severity | Classification | Host | User | MITRE ATT&CK | SHA-256 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    if alerts:
        for alert in alerts:
            mitre = f"{alert.get('mitre_tactic') or 'Unmapped'} / {alert.get('mitre_technique') or 'Unmapped'}"
            lines.append("| " + " | ".join(_md_cell(value) for value in [
                alert.get("alert_id"), alert.get("timestamp"), alert.get("current_severity") or alert.get("severity_hint"),
                alert.get("classification"), alert.get("host"), alert.get("username"), mitre, alert.get("sha256_hash") or "Not recorded",
            ]) + " |")
    else:
        lines.append("| No linked alerts | — | — | — | — | — | — | — |")

    lines.extend(["", *_markdown_timeline(dossier["chronological_timeline"]), "", "## Analyst Investigation Notes", ""])
    notes = dossier["analyst_investigation_notes"]
    if not notes:
        lines.append("No analyst investigation notes recorded.")
    else:
        for note in notes:
            lines.append(
                f"- **{_md_cell(note.get('created_at'))} — {_md_cell(note.get('analyst_name') or 'Analyst')}** "
                f"(target: {_md_cell(note.get('target_type'))} `{_md_cell(note.get('target_id'))}`): "
                f"{_md_cell(note.get('note_text'))}"
            )

    lines.extend(["", "## Full Audit Log History for This Case", ""])
    audit = dossier["audit_log_history"]
    if not audit:
        lines.append("No audit-log entries were associated with this case or its linked alerts.")
    else:
        lines.extend([
            "| Log ID | Timestamp | Actor | Action | Target ID | Details |",
            "|---:|---|---|---|---|---|",
        ])
        for item in audit:
            lines.append("| " + " | ".join(_md_cell(item.get(key)) for key in [
                "log_id", "timestamp", "actor", "action", "target_id", "details"
            ]) + " |")
    lines.extend(["", "---", "Generated locally by the Offline SOC Alert Triage and Incident Case Manager. This training report is not a substitute for approved incident-response procedures."])
    return "\n".join(lines)


def export_technical_dossier_json(
    case_id: str,
    db_path: str | Path | None = None,
    actor: str = "SOC Analyst",
) -> str:
    """Export the full technical dossier as formatted JSON and log the action."""
    dossier = _build_dossier_data(
        case_id, db_path=db_path, actor=actor, export_action="EXPORT_TECHNICAL_DOSSIER_JSON"
    )
    return json.dumps(dossier, ensure_ascii=False, indent=2, sort_keys=False, default=str)


def export_technical_dossier_html(
    case_id: str,
    db_path: str | Path | None = None,
    actor: str = "SOC Analyst",
) -> str:
    """Export a self-contained, print-ready HTML technical investigation dossier."""
    dossier = _build_dossier_data(
        case_id, db_path=db_path, actor=actor, export_action="EXPORT_TECHNICAL_DOSSIER_HTML"
    )
    case = dossier["case_metadata"]
    summary = dossier["executive_summary"]
    alerts = dossier["linked_alerts"]
    timeline = dossier["chronological_timeline"]
    notes = dossier["analyst_investigation_notes"]
    audit = dossier["audit_log_history"]
    esc = lambda value: html.escape(_display(value), quote=True)

    alert_rows = "".join(
        "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in [
            item.get("alert_id"), item.get("timestamp"), item.get("current_severity") or item.get("severity_hint"),
            item.get("classification"), item.get("host"), item.get("username"),
            f"{item.get('mitre_tactic') or 'Unmapped'} / {item.get('mitre_technique') or 'Unmapped'}",
            item.get("sha256_hash") or item.get("raw_hash_sha256") or "Not recorded",
        ]) + "</tr>"
        for item in alerts
    ) or '<tr><td colspan="8">No linked alerts.</td></tr>'
    warning_rows = "".join(
        f"<li><strong>{esc(row.get('record_id'))}</strong> · {esc(row.get('timestamp'))} · {esc(row.get('summary'))}</li>"
        for row in timeline.get("warning_section", {}).get("records", [])
    ) or "<li>No missing or unverified timestamp records.</li>"
    timeline_rows = "".join(
        f"<li><strong>{esc(row.get('timestamp'))}</strong> · {esc(row.get('record_type'))} · "
        f"{esc(row.get('record_id'))} · {esc(row.get('summary'))}</li>"
        for row in timeline.get("timeline", [])
    ) or "<li>No chronologically verified events.</li>"
    note_rows = "".join(
        f"<li><strong>{esc(note.get('created_at'))} · {esc(note.get('analyst_name') or note.get('author'))}</strong> "
        f"({esc(note.get('target_type') or ('case' if note.get('case_id') else 'alert'))}): {esc(note.get('note_text'))}</li>"
        for note in notes
    ) or "<li>No analyst notes.</li>"
    audit_rows = "".join(
        "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in [
            row.get("log_id"), row.get("timestamp"), row.get("actor"), row.get("action"),
            row.get("target_id"), row.get("old_value"), row.get("new_value"), row.get("entry_hash"),
        ]) + "</tr>"
        for row in audit
    ) or '<tr><td colspan="8">No case-related audit events.</td></tr>'

    return f"""<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Technical Dossier — {esc(case.get('title') or case_id)}</title>
<style>body{{font:13px/1.45 Arial,sans-serif;color:#172033;margin:28px;background:#eef2f6}}main{{max-width:1200px;margin:auto;padding:30px;background:white}}h1{{color:#173b66}}h2{{margin-top:26px;color:#173b66;border-bottom:1px solid #cbd5e1;padding-bottom:6px}}table{{width:100%;border-collapse:collapse;font-size:11px;table-layout:fixed;word-break:break-word}}th,td{{border:1px solid #d5dde7;padding:6px;text-align:left;vertical-align:top}}th{{background:#173b66;color:white}}.meta,.panel{{padding:12px;background:#f3f6fa;border:1px solid #d5dde7;margin:12px 0}}.warn{{background:#fff3d1;padding:12px;border-left:4px solid #bd8420}}pre{{white-space:pre-wrap}}@media print{{body{{margin:0;background:white}}main{{max-width:none;padding:0}}h2{{break-after:avoid}}tr,li{{break-inside:avoid}}}}</style></head><body><main>
<h1>Technical Investigation Dossier</h1><div class=\"meta\"><strong>{esc(case.get('title') or case_id)}</strong><br>Case ID: {esc(case_id)} · Owner: {esc(case.get('owner'))} · Status: {esc(case.get('status'))}<br>Priority score: {int(case.get('risk_score') or 0)}/100 — {esc(case.get('priority_tier'))}<br>Next review action: {esc(case.get('next_review_action'))}</div>
<h2>Executive Summary</h2><p>{esc(summary.get('narrative'))}</p><p>{esc(summary.get('business_impact'))}</p><p>Linked alerts: {summary.get('linked_alert_count',0)} · Affected hosts: {summary.get('affected_host_count',0)} · Affected users: {summary.get('affected_user_count',0)}</p>
<h2>Risk Score + Point Breakdown</h2><pre>{esc(case.get('risk_breakdown'))}</pre>
<h2>Linked Alerts (SHA-256 / MITRE / Classification)</h2><table><thead><tr><th>Alert ID</th><th>Timestamp</th><th>Severity</th><th>Classification</th><th>Host</th><th>User</th><th>MITRE ATT&amp;CK</th><th>SHA-256</th></tr></thead><tbody>{alert_rows}</tbody></table>
<h2>Missing / Unverified Timestamp Records</h2><div class=\"warn\"><ul>{warning_rows}</ul></div>
<h2>Chronological Timeline</h2><ol>{timeline_rows}</ol>
<h2>Analyst Investigation Notes</h2><ul>{note_rows}</ul>
<h2>Full Audit Log History for This Case</h2><table><thead><tr><th>Log ID</th><th>Timestamp</th><th>Analyst</th><th>Action</th><th>Entity</th><th>Old Value</th><th>New Value</th><th>Entry Hash</th></tr></thead><tbody>{audit_rows}</tbody></table>
<footer><p>Generated locally by the Offline SOC Alert Triage &amp; Incident Case Manager. Synthetic training data only.</p></footer></main></body></html>"""


def export_executive_brief_html(
    case_id: str,
    db_path: str | Path | None = None,
    actor: str = "SOC Analyst",
    playbook_path: str | Path | None = None,
) -> str:
    """Create a self-contained, print-ready one-page HTML boardroom brief."""
    dossier = _build_dossier_data(
        case_id, db_path=db_path, actor=actor, export_action="EXPORT_EXECUTIVE_BRIEF_HTML"
    )
    case = dossier["case_metadata"]
    summary = dossier["executive_summary"]
    alerts = dossier["linked_alerts"]
    timeline = dossier["chronological_timeline"]
    playbooks = _load_playbooks(playbook_path)

    esc = lambda value: html.escape(_display(value), quote=True)
    hosts = sorted({str(item.get("host")) for item in alerts if item.get("host") and str(item.get("host")).casefold() not in {"n/a", "unknown"}})
    users = sorted({str(item.get("username")) for item in alerts if item.get("username") and str(item.get("username")).casefold() not in {"n/a", "unknown"}})
    sequence_items = []
    for item in timeline.get("timeline", []):
        if item.get("record_type") != "alert":
            continue
        tactic = str(item.get("mitre_tactic") or "Unmapped")
        technique = str(item.get("mitre_technique") or "Unmapped")
        sequence_items.append(
            f"<li><strong>{esc(item.get('timestamp'))}</strong> — {esc(item.get('event_type'))} "
            f"({esc(item.get('severity'))}) on {esc(item.get('host'))}; "
            f"<strong>MITRE tactic/stage:</strong> {esc(tactic)}; <strong>technique:</strong> {esc(technique)}. "
            f"{esc(item.get('summary'))}</li>"
        )
    if not sequence_items:
        sequence_items = ["<li>No timestamp-verified alert sequence is available. Review unverified records in the technical dossier.</li>"]

    containment_items: list[str] = []
    included_types: set[str] = set()
    for alert in alerts:
        event_type = str(alert.get("event_type") or "")
        if not event_type or event_type in included_types:
            continue
        included_types.add(event_type)
        playbook = playbooks.get(event_type, {})
        for step in playbook.get("containment_steps", []):
            containment_items.append(f"<li><strong>{esc(event_type)}:</strong> {esc(step)}</li>")
    if not containment_items:
        containment_items = ["<li>No matching local containment playbook was found. Follow approved incident-response procedures.</li>"]

    risk_score = int(case.get("risk_score") or 0)
    risk_tier = str(case.get("priority_tier") or "P4 - Low")
    warning_count = int(timeline.get("warning_section", {}).get("count", 0))
    severity_parts = " · ".join(f"{html.escape(str(key))}: {int(value)}" for key, value in sorted(summary["severity_counts"].items())) or "No linked alerts"
    host_list = ", ".join(esc(value) for value in hosts) or "None recorded"
    user_list = ", ".join(esc(value) for value in users) or "None recorded"
    next_action = esc(case.get("next_review_action"))
    risk_breakdown = esc(case.get("risk_breakdown"))
    title = esc(case.get("title") or case_id)
    generated = esc(dossier["report_metadata"]["generated_at"])
    warning_banner = (
        f'<div class="warning"><strong>Evidence timestamp warning:</strong> {warning_count} record(s) have missing or unverified timestamps. '
        "They are separated in the technical dossier and are not placed into the ordered sequence.</div>"
        if warning_count else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Executive Incident Brief — {title}</title>
<style>
:root {{ color-scheme: light; --ink:#172033; --muted:#5d6879; --line:#d9e0e8; --panel:#f4f7fb; --accent:#183b66; --risk:#8f2f2f; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:28px; background:#eef2f6; color:var(--ink); font:14px/1.45 Arial,Helvetica,sans-serif; }}
.page {{ max-width:1050px; margin:0 auto; padding:34px 40px; background:#fff; box-shadow:0 4px 24px rgba(15,23,42,.10); }}
header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:24px; padding-bottom:18px; border-bottom:3px solid var(--accent); }}
h1 {{ margin:0 0 8px; font-size:27px; letter-spacing:-.3px; }}
.kicker {{ color:var(--muted); text-transform:uppercase; letter-spacing:1.3px; font-size:10px; font-weight:bold; }}
.meta {{ text-align:right; color:var(--muted); font-size:11px; }}
.hero {{ display:grid; grid-template-columns:1fr 190px; gap:18px; margin:20px 0; }}
.headline,.risk-card {{ padding:18px; background:var(--panel); border:1px solid var(--line); border-radius:8px; }}
.headline h2 {{ margin:0 0 8px; font-size:20px; }}
.risk-card {{ background:#fff6f5; border-color:#edc9c5; text-align:center; }}
.score {{ font-size:36px; font-weight:700; color:var(--risk); }}
.tier {{ font-weight:bold; color:var(--risk); }}
section {{ margin-top:20px; break-inside:avoid; }}
h3 {{ margin:0 0 9px; padding-bottom:6px; font-size:15px; border-bottom:1px solid var(--line); color:var(--accent); }}
.grid {{ display:grid; grid-template-columns:1fr 1fr; gap:14px; }}
.card {{ padding:14px; border:1px solid var(--line); border-radius:7px; }}
ul {{ margin:8px 0 0; padding-left:20px; }}
li {{ margin:5px 0; }}
.breakdown {{ white-space:pre-wrap; background:var(--panel); border-radius:6px; padding:12px; font:11px/1.45 Consolas,monospace; }}
.warning {{ margin-top:12px; padding:10px 12px; background:#fff4d6; border-left:4px solid #bd8420; color:#5f4714; }}
footer {{ margin-top:24px; padding-top:10px; border-top:1px solid var(--line); color:var(--muted); font-size:10px; }}
@media (max-width:700px) {{ body {{ padding:0; }} .page {{ padding:22px; }} .hero,.grid {{ grid-template-columns:1fr; }} header {{ flex-direction:column; }} .meta {{ text-align:left; }} }}
@media print {{ @page {{ size:A4; margin:8mm; }} body {{ padding:0; background:#fff; font-size:10px; line-height:1.28; }} .page {{ max-width:none; padding:0; box-shadow:none; }} header {{ padding-bottom:10px; }} h1 {{ font-size:21px; }} .hero {{ margin:12px 0; gap:10px; }} .headline,.risk-card,.card {{ padding:10px; }} section {{ margin-top:11px; }} h3 {{ font-size:12px; margin-bottom:5px; }} li {{ margin:2px 0; }} .score {{ font-size:28px; }} .card,.headline,.risk-card {{ break-inside:avoid; }} a {{ color:inherit; text-decoration:none; }} }}
</style>
</head>
<body>
<main class="page">
<header>
  <div><div class="kicker">SOC Incident Management · Executive Brief</div><h1>{title}</h1><div>Case {esc(case_id)} · {esc(case.get('status'))} · Owner: {esc(case.get('owner') or 'Unassigned')}</div></div>
  <div class="meta">Generated locally<br>{generated}<br>Offline training record</div>
</header>
<div class="hero">
  <div class="headline"><div class="kicker">Incident headline</div><h2>{title}</h2><div>{html.escape(summary['narrative'], quote=True)}</div></div>
  <div class="risk-card"><div class="kicker">Business risk rating</div><div class="score">{risk_score}<small style="font-size:14px">/100</small></div><div class="tier">{html.escape(risk_tier)}</div></div>
</div>
{warning_banner}
<div class="grid">
  <section class="card"><h3>Affected Assets &amp; Users</h3><p><strong>Hosts:</strong> {host_list}</p><p><strong>Users:</strong> {user_list}</p><p><strong>Linked alerts:</strong> {summary['linked_alert_count']} · <strong>Severity profile:</strong> {severity_parts}</p></section>
  <section class="card"><h3>Business Risk Score Breakdown</h3><div class="breakdown">{risk_breakdown}</div></section>
</div>
<section class="card"><h3>Business Impact Assessment</h3><p>{html.escape(summary.get('business_impact', 'Potential business impact has not been confirmed.'))}</p><p><strong>Observed severity profile:</strong> {severity_parts}</p></section>
<section><h3>Key Attack Sequence Summary &amp; MITRE Kill-Chain Stages</h3><ol>{''.join(sequence_items)}</ol></section>
<section><h3>Containment Playbook Recommendations</h3><ul>{''.join(containment_items)}</ul><p><em>Recommendations are training guidance. Confirm evidence and follow approved organizational authorization and response procedures before taking action.</em></p></section>
<section class="card"><h3>Next Review Action</h3><p>{next_action}</p></section>
<footer>Confidential training artifact · Generated from local synthetic or analyst-entered records · No external services were contacted.</footer>
</main>
</body>
</html>"""


def build_case_report(case_id: str, db_path: str | Path | None = None, playbook_path: str | Path | None = None) -> str:
    """Backward-compatible Markdown report builder retained for earlier UI/tests."""
    case, alerts, notes = _case_context(case_id, db_path)
    score = score_case(alerts)
    playbooks = _load_playbooks(playbook_path)
    lines = [
        f"# Incident Case Report: {case.get('title') or case_id}", "",
        f"- **Case ID:** {case_id}", f"- **Owner:** {case.get('owner') or 'Unassigned'}",
        f"- **Status:** {case.get('status') or 'Unknown'}",
        f"- **Created:** {case.get('created_at') or 'Unknown'}",
        f"- **Last updated:** {case.get('updated_at') or 'Unknown'}",
        f"- **Risk score:** {case.get('risk_score') if case.get('risk_score') is not None else score['risk_score']} / 100 ({score['priority_tier']})", "",
        "## Next review action", case.get("next_review_action") or score["next_review_action"], "",
        "## Risk breakdown", case.get("risk_breakdown") or score["risk_breakdown"], "",
        f"## Alerts ({len(alerts)})",
    ]
    if not alerts:
        lines.append("No alerts are currently attached to this case.")
    for alert in alerts:
        lines.extend([
            f"### {alert.get('alert_id')} — {alert.get('event_type')}",
            f"- Timestamp: {alert.get('timestamp') or 'Missing'} (valid: {'yes' if alert.get('timestamp_valid') else 'no'})",
            f"- Host / user: {alert.get('host') or 'Unknown'} / {alert.get('username') or 'Unknown'}",
            f"- Source IP: {alert.get('source_ip') or 'Unknown'}",
            f"- Severity: {alert.get('current_severity') or alert.get('severity_hint') or 'Unknown'}",
            f"- Description: {alert.get('description') or 'No description'}",
        ])
        playbook = playbooks.get(str(alert.get("event_type") or ""), {})
        if playbook:
            lines.append(f"- MITRE: {playbook.get('mitre_tactic', 'N/A')} / {playbook.get('mitre_technique', 'N/A')}")
        lines.append("")
    lines.append("## Relevant playbook guidance")
    relevant_types = list(dict.fromkeys(str(alert.get("event_type") or "") for alert in alerts))
    added = False
    for event_type in relevant_types:
        playbook = playbooks.get(event_type)
        if not playbook:
            continue
        added = True
        lines.extend([f"### {event_type}", "**False-positive checks**"])
        lines.extend(f"- {step}" for step in playbook.get("false_positive_checks", []))
        lines.append("**Containment steps (follow local authorization and procedures)**")
        lines.extend(f"- {step}" for step in playbook.get("containment_steps", []))
        lines.append("")
    if not added:
        lines.append("No matching playbook entries were found.")
    lines.append("## Analyst notes")
    if not notes:
        lines.append("No case notes recorded.")
    for note in notes:
        lines.append(f"- **{note.get('created_at')} — {note.get('analyst_name') or 'Analyst'}:** {note.get('note_text')}")
    lines.extend(["", "---", "Generated locally by the Offline SOC Alert Triage and Incident Case Manager."])
    return "\n".join(lines)


def alerts_to_csv(alerts: list[dict[str, Any]]) -> str:
    output = io.StringIO()
    columns = [
        "alert_id", "timestamp", "timestamp_valid", "source", "username", "host", "source_ip",
        "event_type", "description", "severity_hint", "current_severity", "classification", "status", "case_id",
    ]
    writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(alerts)
    return output.getvalue()
