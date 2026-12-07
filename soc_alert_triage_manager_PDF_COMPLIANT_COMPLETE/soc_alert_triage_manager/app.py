"""Offline SOC Alert Triage and Incident Case Manager.

Four-workspace analyst UI for alert triage, correlation, case management,
SLA governance, and evidence reporting. All data remains in local files and SQLite; no live
APIs, external lookups, or network calls are made by the application.
"""
from __future__ import annotations

import json
import os
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

os.environ.setdefault("STREAMLIT_BROWSER_GATHER_USAGE_STATS", "false")

import pandas as pd
import streamlit as st

try:
    import plotly.express as px
except ImportError:  # optional fallback for restricted Python environments
    px = None

from core.correlation import find_alert_clusters, get_entity_blast_radius
from core.database import (
    add_note,
    attach_alerts_to_case,
    create_case,
    get_alert,
    get_alerts,
    get_alerts_with_sla,
    calculate_sla_metrics,
    get_sla_summary,
    verify_audit_chain,
    get_audit_logs,
    get_case,
    get_case_alerts,
    get_cases,
    get_notes,
    init_db,
    log_action,
    remove_alert_from_case,
    reset_operational_data,
    update_alert,
    update_case,
)
from core.filters import filter_alert_records
from core.ingestion import ingest_file, ingest_uploaded_bytes
from core.reporting import (
    alerts_to_csv,
    build_case_timeline,
    export_executive_brief_html,
    export_technical_dossier_json,
    export_technical_dossier_md,
    export_technical_dossier_html,
)
from core.scoring import calculate_case_risk_score

PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / "data"
DB_PATH = PROJECT_ROOT / "soc_triage.db"
PLAYBOOK_PATH = PROJECT_ROOT / "knowledge_base" / "mitre_playbooks.json"
if not PLAYBOOK_PATH.exists():
    PLAYBOOK_PATH = DATA_DIR / "mitre_playbooks.json"
SEVERITIES = ["Critical", "High", "Medium", "Low"]
CLASSIFICATIONS = ["Unclassified", "True Positive", "False Positive", "Needs Review"]
ALERT_STATUSES = ["New", "In Progress", "Escalated", "Closed"]
CASE_STATUSES = ["Open", "In Progress", "Escalated", "Resolved", "Closed"]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_playbooks() -> dict[str, dict[str, Any]]:
    try:
        payload = json.loads(PLAYBOOK_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def record_audit(actor: str, action: str, target_id: str, details: Any) -> None:
    log_action(actor or "SOC Analyst", action, target_id, details, utc_now(), DB_PATH)


def parse_critical_assets(value: str) -> list[str]:
    return list(dict.fromkeys(item.strip() for item in str(value or "").split(",") if item.strip()))


def case_id_new() -> str:
    """Generate case identifiers using the PDF example format INC-YYYY-NNN."""
    year = datetime.now(timezone.utc).year
    prefix = f"INC-{year}-"
    numbers: list[int] = []
    for case in get_cases(DB_PATH):
        match = re.fullmatch(rf"INC-{year}-(\d{{3,}})", str(case.get("case_id") or ""))
        if match:
            numbers.append(int(match.group(1)))
    return f"{prefix}{max(numbers, default=0) + 1:03d}"


def recalculate_case_for_assets(case_id: str, critical_assets: list[str], actor: str | None = None) -> dict[str, Any] | None:
    """Persist the configured critical-asset-aware score for one case."""
    case = get_case(case_id, DB_PATH)
    if not case:
        return None
    result = calculate_case_risk_score(get_case_alerts(case_id, DB_PATH), critical_assets=critical_assets)
    changes: dict[str, Any] = {}
    if int(case.get("risk_score") or 0) != result["risk_score"]:
        changes["risk_score"] = result["risk_score"]
    if (case.get("risk_breakdown") or "") != result["risk_breakdown"]:
        changes["risk_breakdown"] = result["risk_breakdown"]
    # Analyst-authored review actions are workflow data, not scoring output.
    # Only seed a recommendation when no action has been entered yet.
    if not str(case.get("next_review_action") or "").strip():
        changes["next_review_action"] = result["next_review_action"]
    if changes:
        changes["updated_at"] = utc_now()
        update_case(case_id, changes, DB_PATH, actor=actor or "SOC Analyst")
        if actor:
            record_audit(actor, "RECALCULATE_CASE_RISK", case_id, {"risk_score": result["risk_score"], "critical_assets": critical_assets})
    return result


def sync_all_case_scores(critical_assets: list[str]) -> None:
    """Keep saved cases consistent with the sidebar's current asset list."""
    for item in get_cases(DB_PATH):
        recalculate_case_for_assets(str(item["case_id"]), critical_assets)


def render_chart(frame: pd.DataFrame, *, x: str, y: str, title: str, horizontal: bool = False) -> None:
    if frame.empty:
        st.info(f"No data available for {title.lower()}.")
        return
    if px is not None:
        if horizontal:
            figure = px.bar(frame, x=y, y=x, orientation="h", title=title, text=y)
        else:
            figure = px.bar(frame, x=x, y=y, title=title, text=y)
        figure.update_layout(margin=dict(l=12, r=12, t=48, b=12), height=330)
        st.plotly_chart(figure, use_container_width=True)
    else:
        st.markdown(f"**{title}**")
        st.bar_chart(frame.set_index(x)[y])
        st.caption("Plotly is unavailable in this environment; Streamlit's local chart fallback is shown.")


def show_ingestion_summary(result: dict[str, Any]) -> None:
    if not result.get("success"):
        st.error(result.get("error") or "The file could not be imported.")
        return
    st.success(
        f"Imported {result.get('imported_count', 0)} of {result.get('total_records', 0)} records; "
        f"duplicates skipped: {result.get('skipped_count', 0)}."
    )
    cols = st.columns(6)
    cols[0].metric("Valid rows", result.get("valid_rows", 0))
    cols[1].metric("Imported", result.get("imported_count", 0))
    cols[2].metric("Duplicates skipped", result.get("skipped_count", 0))
    cols[3].metric("Blank optional fields", result.get("blank_optional_field_count", 0))
    cols[4].metric("Malformed timestamps", result.get("malformed_timestamp_count", 0))
    cols[5].metric("Invalid IPs / rejected", f"{result.get('invalid_ip_count', 0)} / {result.get('rejected_count', 0)}")
    for warning in result.get("data_quality_warnings") or []:
        st.warning(warning)


def render_note_list(notes: list[dict[str, Any]]) -> None:
    if not notes:
        st.caption("No analyst notes recorded.")
        return
    for note in notes:
        st.caption(f"{note.get('created_at') or 'Time unavailable'} · {note.get('analyst_name') or 'Analyst'}")
        st.write(note.get("note_text") or "")


def create_case_from_alerts(
    title: str,
    owner: str,
    status: str,
    next_action: str,
    alert_ids: list[str],
    actor: str,
    critical_assets: list[str],
) -> str:
    case_id = case_id_new()
    selected_alerts = [get_alert(alert_id, DB_PATH) for alert_id in alert_ids]
    selected_alerts = [item for item in selected_alerts if item]
    risk = calculate_case_risk_score(selected_alerts, critical_assets=critical_assets)
    create_case(
        {
            "case_id": case_id,
            "title": title.strip(),
            "owner": owner.strip() or actor,
            "status": status,
            "risk_score": risk["risk_score"],
            "risk_breakdown": risk["risk_breakdown"],
            "created_at": utc_now(),
            "updated_at": utc_now(),
            "next_review_action": next_action.strip() or risk["next_review_action"],
        },
        alert_ids,
        DB_PATH,
        actor=actor,
    )
    recalculate_case_for_assets(case_id, critical_assets)
    record_audit(actor, "CREATE_CASE", case_id, {"alert_ids": alert_ids, "risk_score": risk["risk_score"]})
    return case_id


st.set_page_config(
    page_title="SOC Alert Triage & Incident Case Manager",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
st.markdown(
    """
    <style>
    .block-container {padding-top:1.35rem; padding-bottom:2rem; max-width:1600px;}
    [data-testid="stMetric"] {background:rgba(90,110,140,.10); padding:12px 14px; border-radius:10px; border:1px solid rgba(128,145,170,.18);}
    .soc-subtitle {color:#9aa7b8; font-size:.92rem; margin-top:-.5rem;}
    div[data-testid="stExpander"] {border-radius:10px;}
    </style>
    """,
    unsafe_allow_html=True,
)
init_db(DB_PATH)
playbooks = load_playbooks()

st.title("🛡️ SOC Alert Triage and Incident Case Manager")
st.markdown('<div class="soc-subtitle">Offline SOC operations workspace · Synthetic training data · Local SQLite evidence store</div>', unsafe_allow_html=True)

if "analyst_name" not in st.session_state:
    st.session_state["analyst_name"] = "SOC Analyst"
if "critical_assets_text" not in st.session_state:
    st.session_state["critical_assets_text"] = "FIN-SRV-01, DC-01, DB-PROD-01"

with st.sidebar:
    st.header("SOC Workspace")
    analyst = st.text_input("Active Analyst Name", key="analyst_name").strip() or "SOC Analyst"
    uploaded_files = st.file_uploader("Import alert files (CSV / JSON)", type=["csv", "json"], accept_multiple_files=True, key="soc_file_upload")
    if st.button("Import Uploaded File(s)", use_container_width=True, disabled=not uploaded_files):
        outcomes = [ingest_uploaded_bytes(item.name, item.getvalue(), DB_PATH, actor=analyst) for item in uploaded_files]
        st.session_state["last_ingestion_results"] = outcomes
        for outcome in outcomes:
            record_audit(analyst, "IMPORT_UPLOADED_FILE", outcome.get("file_name", "uploaded"), outcome)
        st.rerun()
    if st.button("Load Built-in Demo Dataset", type="primary", use_container_width=True):
        outcome = ingest_file(DATA_DIR / "synthetic_alerts.csv", DB_PATH, actor=analyst)
        st.session_state["last_ingestion_results"] = [outcome]
        record_audit(analyst, "LOAD_BUILTIN_DEMO_DATASET", "synthetic_alerts.csv", outcome)
        st.rerun()
    st.divider()
    critical_assets_text = st.text_input(
        "Critical Assets (comma-separated)",
        help="These hosts receive the +15 critical-asset bonus in case risk scores.",
        key="critical_assets_text",
    )
    critical_assets = parse_critical_assets(critical_assets_text)
    st.caption(f"{len(critical_assets)} critical asset(s) configured")
    with st.expander("Database Maintenance"):
        st.caption("Reset deletes alerts, cases, and notes. The audit trail is preserved and records the reset.")
        confirm_reset = st.checkbox("I understand this clears local operational records", key="confirm_operational_reset")
        if st.button("Reset Alerts / Cases / Notes", disabled=not confirm_reset, use_container_width=True):
            reset_counts = reset_operational_data(DB_PATH, actor=analyst)
            st.session_state.pop("last_blast_radius", None)
            st.session_state.pop("last_blast_radius_source", None)
            st.success(f"Reset complete: {reset_counts['deleted_alerts']} alerts, {reset_counts['deleted_cases']} cases, {reset_counts['deleted_notes']} notes removed. Audit history preserved.")
            st.rerun()
    st.divider()
    st.caption(f"Local database: `{DB_PATH.name}`")
    st.caption("No live APIs, external lookups, or network calls are used.")

sync_all_case_scores(critical_assets)

if "last_ingestion_results" in st.session_state:
    for ingestion_result in st.session_state.pop("last_ingestion_results"):
        with st.container():
            show_ingestion_summary(ingestion_result)

all_alerts = get_alerts_with_sla(DB_PATH)
all_cases = get_cases(DB_PATH)

# The PDF specifies four dedicated analyst workspaces. Smart suggestions are
# included in the Overview, matching the required SOC command overview.
tab_overview, tab_triage, tab_cases, tab_audit = st.tabs(
    [
        "📊 SOC Executive Overview & KPIs",
        "🔎 Alert Triage & Entity Inspector",
        "📁 Incident Case Manager & Attack Timeline",
        "🧾 Audit Log & Data Health",
    ]
)

# ---------------------------------------------------------------------------
# TAB 1 — OVERVIEW & KPIs
# ---------------------------------------------------------------------------
with tab_overview:
    st.subheader("SOC Operations Overview")
    total_alerts = len(all_alerts)
    unclassified_count = sum(str(a.get("classification") or "Unclassified") == "Unclassified" for a in all_alerts)
    true_positive_count = sum(str(a.get("classification") or "").casefold() == "true positive" for a in all_alerts)
    open_cases = [case for case in all_cases if str(case.get("status") or "Open").casefold() not in {"closed", "resolved"}]
    p1_cases = [case for case in all_cases if int(case.get("risk_score") or 0) >= 75]
    kpis = st.columns(5)
    kpis[0].metric("Total Alerts", total_alerts)
    kpis[1].metric("Unclassified Queue", unclassified_count)
    kpis[2].metric("True Positives", true_positive_count)
    kpis[3].metric("Open Cases", len(open_cases))
    kpis[4].metric("P1 Critical Cases", len(p1_cases))

    st.markdown("#### SLA Response Governance")
    sla_summary = get_sla_summary(all_alerts)
    sla_cols = st.columns(4)
    sla_cols[0].metric("SLA On Track", sla_summary["On Track"])
    sla_cols[1].metric("SLA At Risk", sla_summary["At Risk"])
    sla_cols[2].metric("SLA Breached", sla_summary["Breached"])
    sla_cols[3].metric("First Response Met", sla_summary["Met"])

    st.markdown("#### Security Operations Analytics")
    if all_alerts:
        col_a, col_b = st.columns(2)
        with col_a:
            severity_frame = pd.DataFrame(all_alerts).groupby("current_severity", dropna=False).size().reset_index(name="count")
            render_chart(severity_frame, x="current_severity", y="count", title="Alerts by Severity")
        with col_b:
            classification_frame = pd.DataFrame(all_alerts).groupby("classification", dropna=False).size().reset_index(name="count")
            render_chart(classification_frame, x="classification", y="count", title="Classification Breakdown")
        host_frame = (
            pd.DataFrame([a for a in all_alerts if a.get("host") and str(a.get("host")).casefold() not in {"n/a", "unknown"}])
            .groupby("host").size().reset_index(name="count").sort_values("count", ascending=False).head(10)
            if any(a.get("host") for a in all_alerts) else pd.DataFrame(columns=["host", "count"])
        )
        render_chart(host_frame, x="host", y="count", title="Top Targeted Hosts", horizontal=True)
        st.markdown("#### Latest Alerts")
        recent_columns = ["alert_id", "timestamp", "event_type", "current_severity", "classification", "host", "username", "status", "case_id"]
        st.dataframe(pd.DataFrame(all_alerts)[recent_columns].head(15), use_container_width=True, hide_index=True)
    else:
        st.info("No alerts have been ingested. Use the sidebar demo button or import a local CSV/JSON file.")

# ---------------------------------------------------------------------------
# TAB 2 — TRIAGE QUEUE & INSPECTOR
# ---------------------------------------------------------------------------
with tab_triage:
    st.subheader("Alert Triage Queue & Inspector")
    st.caption("Filter and inspect evidence, validate the local playbook checks, and record analyst decisions.")
    hosts = sorted({str(a.get("host")) for a in all_alerts if a.get("host") and str(a.get("host")).casefold() not in {"n/a", "unknown"}})
    users = sorted({str(a.get("username")) for a in all_alerts if a.get("username") and str(a.get("username")).casefold() not in {"n/a", "unknown"}})
    source_ips = sorted({str(a.get("source_ip")) for a in all_alerts if a.get("source_ip") and str(a.get("source_ip")).casefold() not in {"n/a", "unknown"}})
    severities = ["All"] + [item for item in SEVERITIES if any(str(a.get("current_severity")).title() == item for a in all_alerts)]
    classifications = ["All"] + sorted({str(a.get("classification") or "Unclassified") for a in all_alerts})

    f1, f2, f3 = st.columns(3)
    search_text = f1.text_input("Search alert text / ID")
    host_choice = f2.selectbox("Host", ["All"] + hosts)
    user_choice = f3.selectbox("Username", ["All"] + users)
    f4, f5, f6, f7 = st.columns(4)
    ip_choice = f4.selectbox("Source IP", ["All"] + source_ips)
    severity_choice = f5.selectbox("Severity", severities)
    classification_choice = f6.selectbox("Classification", classifications)
    status_options = ["All"] + sorted({str(item.get("status") or "New") for item in all_alerts})
    status_choice = f7.selectbox("Status", status_options)

    valid_dates: list[date] = []
    for alert in all_alerts:
        if int(alert.get("timestamp_valid") or 0) == 1:
            try:
                valid_dates.append(datetime.fromisoformat(str(alert.get("timestamp"))[:19]).date())
            except (TypeError, ValueError):
                pass
    date_from = date_to = None
    if valid_dates:
        min_date, max_date = min(valid_dates), max(valid_dates)
        date_value = st.date_input("Date range (UTC)", value=(min_date, max_date), min_value=min_date, max_value=max_date)
        if isinstance(date_value, (tuple, list)):
            if len(date_value) >= 1:
                date_from = date_value[0]
            if len(date_value) >= 2:
                date_to = date_value[1]
        elif isinstance(date_value, date):
            date_from = date_to = date_value
    else:
        st.caption("A date filter becomes available when timestamp-valid alerts exist.")

    filtered_alerts = filter_alert_records(
        all_alerts,
        search_text=search_text,
        host=host_choice,
        username=user_choice,
        source_ip=ip_choice,
        severity=None if severity_choice == "All" else severity_choice,
        classification=None if classification_choice == "All" else classification_choice,
        status=None if status_choice == "All" else status_choice,
        date_from=date_from,
        date_to=date_to,
    )
    st.caption(f"Showing {len(filtered_alerts)} of {len(all_alerts)} alert(s)")
    filtered_metrics = st.columns(3)
    filtered_metrics[0].metric("Matching Alerts", len(filtered_alerts))
    filtered_metrics[1].metric("Matching High/Critical", sum(str(item.get("current_severity")).title() in {"High", "Critical"} for item in filtered_alerts))
    filtered_metrics[2].metric("Matching SLA Breaches", sum(calculate_sla_metrics(item)["breached"] for item in filtered_alerts))
    queue_col, inspector_col = st.columns([1.15, 1], gap="large")
    with queue_col:
        st.markdown("#### Alert Queue")
        queue_fields = ["alert_id", "timestamp", "current_severity", "classification", "host", "username", "source_ip", "status", "sla_status", "case_id"]
        if filtered_alerts:
            queue_event = st.dataframe(
                pd.DataFrame(filtered_alerts)[queue_fields],
                use_container_width=True,
                hide_index=True,
                on_select="rerun",
                selection_mode="single-row",
                key="alert_queue_table",
            )
            selected_row_indices = getattr(getattr(queue_event, "selection", None), "rows", []) if queue_event is not None else []
        else:
            selected_row_indices = []
            st.info("No alerts match the selected criteria.")

    with inspector_col:
        st.markdown("#### Alert Inspector")
        selected_default = None
        if filtered_alerts:
            if selected_row_indices and selected_row_indices[0] < len(filtered_alerts):
                selected_default = filtered_alerts[selected_row_indices[0]]["alert_id"]
            inspector_options = [item["alert_id"] for item in filtered_alerts]
            default_index = inspector_options.index(selected_default) if selected_default in inspector_options else 0
            selected_id = st.selectbox("Inspect alert ID", inspector_options, index=default_index, key="inspector_alert_id")
            selected_alert = get_alert(selected_id, DB_PATH)
        else:
            selected_alert = None
            selected_id = None

        if selected_alert:
            st.markdown(f"**{selected_alert.get('event_type')}** · {selected_alert.get('current_severity')} · `{selected_id}`")
            sla_detail = calculate_sla_metrics(selected_alert)
            sla_cols = st.columns(3)
            sla_cols[0].metric("SLA Target", f"{sla_detail['target_minutes']} min")
            sla_cols[1].metric("SLA Status", sla_detail["status"])
            sla_cols[2].metric("Minutes Remaining", sla_detail["remaining_minutes"] if not sla_detail["breached"] else 0)
            st.caption(f"SLA due: {sla_detail['due_at']} · First response: {sla_detail['first_response_at'] or 'Not recorded'}")
            st.write(selected_alert.get("description") or "No description recorded.")
            st.caption(f"Host: {selected_alert.get('host') or 'N/A'} · User: {selected_alert.get('username') or 'N/A'} · Source IP: {selected_alert.get('source_ip') or 'N/A'}")
            st.markdown("**SHA-256 Evidence Hash**")
            st.code(selected_alert.get("sha256_hash") or "No hash available", language="text")
            st.markdown("**MITRE ATT&CK Mapping**")
            st.write(f"Tactic: {selected_alert.get('mitre_tactic') or 'Unmapped'}")
            st.write(f"Technique: {selected_alert.get('mitre_technique') or 'Unmapped'}")
            with st.expander("Original raw record", expanded=False):
                try:
                    st.json(json.loads(selected_alert.get("raw_json") or "{}"))
                except json.JSONDecodeError:
                    st.code(selected_alert.get("raw_json") or "Raw record unavailable")

            playbook = playbooks.get(str(selected_alert.get("event_type") or ""), {})
            with st.expander("Guided False-Positive Verification Checklist", expanded=True):
                checks = playbook.get("false_positive_checks", [])
                if checks:
                    for check_index, check in enumerate(checks, start=1):
                        st.checkbox(str(check), key=f"fpcheck_{selected_id}_{check_index}")
                else:
                    st.info("No local false-positive checklist is mapped for this event type.")

            current_classification = str(selected_alert.get("classification") or "Unclassified")
            class_options = list(CLASSIFICATIONS)
            if current_classification not in class_options:
                class_options.append(current_classification)
            current_severity = str(selected_alert.get("current_severity") or "Medium").title()
            with st.form(f"alert_update_{selected_id}"):
                new_classification = st.selectbox("Classification", class_options, index=class_options.index(current_classification))
                new_severity = st.selectbox("Severity", SEVERITIES, index=SEVERITIES.index(current_severity) if current_severity in SEVERITIES else 2)
                current_status = str(selected_alert.get("status") or "New")
                status_options = list(ALERT_STATUSES)
                if current_status not in status_options:
                    status_options.append(current_status)
                new_status = st.selectbox("Workflow Status", status_options, index=status_options.index(current_status))
                if st.form_submit_button("Save Triage Decision", type="primary"):
                    previous_case_id = selected_alert.get("case_id")
                    update_alert(selected_id, {"classification": new_classification, "current_severity": new_severity, "status": new_status}, DB_PATH, actor=analyst)
                    if previous_case_id:
                        recalculate_case_for_assets(str(previous_case_id), critical_assets, analyst)
                    record_audit(analyst, "UPDATE_ALERT_TRIAGE", selected_id, {"classification": new_classification, "severity": new_severity, "status": new_status})
                    st.success("Triage decision saved and audit logged.")
                    st.rerun()

            with st.form(f"alert_note_{selected_id}"):
                note_text = st.text_area("Timestamped Analyst Note", placeholder="Record evidence reviewed, validation steps, and outcome…")
                if st.form_submit_button("Add Analyst Note", disabled=not note_text.strip()):
                    add_note("alert", selected_id, analyst, note_text.strip(), utc_now(), DB_PATH)
                    record_audit(analyst, "ADD_ALERT_NOTE", selected_id, {"note": note_text.strip()})
                    st.success("Analyst note saved.")
                    st.rerun()
            render_note_list(get_notes("alert", selected_id, DB_PATH))

            pivot_options = {"Host": ("host", selected_alert.get("host")), "User": ("user", selected_alert.get("username")), "IP": ("ip", selected_alert.get("source_ip"))}
            valid_pivots = [label for label, (_, value) in pivot_options.items() if value and str(value).casefold() not in {"n/a", "unknown"}]
            if valid_pivots:
                pivot_choice = st.selectbox("Pivot entity", valid_pivots, key=f"pivot_entity_{selected_id}")
                pivot_type, pivot_value = pivot_options[pivot_choice]
                if st.button("Pivot on Entity", key=f"pivot_button_{selected_id}"):
                    st.session_state["last_blast_radius"] = get_entity_blast_radius(pivot_type, str(pivot_value), DB_PATH)
                    st.session_state["last_blast_radius_source"] = selected_id
                    record_audit(analyst, "PIVOT_ENTITY", selected_id, {"entity_type": pivot_type, "entity_value": pivot_value})
            blast = st.session_state.get("last_blast_radius")
            if blast and selected_alert and st.session_state.get("last_blast_radius_source") == selected_id:
                with st.expander(f"Entity blast radius: {blast.get('entity_type')} {blast.get('entity_value')}", expanded=True):
                    st.metric("Related alerts", len(blast.get("alerts", [])))
                    st.write("Related hosts: " + (", ".join(blast.get("related_hosts", [])) or "None"))
                    st.write("Related users: " + (", ".join(blast.get("related_users", [])) or "None"))
                    if blast.get("alerts"):
                        st.dataframe(pd.DataFrame(blast["alerts"])[["alert_id", "timestamp", "event_type", "host", "username", "source_ip", "case_id"]], use_container_width=True, hide_index=True)

# ---------------------------------------------------------------------------
# SMART CORRELATION SUGGESTIONS — INCLUDED IN WORKSPACE 1
# ---------------------------------------------------------------------------
with tab_overview:
    st.divider()
    st.subheader("Smart Correlation Suggestions & Case Builder")
    st.caption("Transparent time-window and shared-entity correlation. Every promoted cluster becomes an analyst-owned incident case.")
    time_window = st.slider("Correlation time window (minutes)", min_value=5, max_value=180, value=30, step=5)
    clusters = find_alert_clusters(time_window_minutes=time_window, min_alerts=2, db_path=DB_PATH)
    if clusters:
        st.success(f"Detected {len(clusters)} candidate cluster(s). Only unlinked alerts with verified timestamps are considered.")
        for cluster in clusters:
            with st.expander(
                f"{cluster['cluster_id']} · {cluster['alert_count']} alerts · {cluster['pivot_type']}: {cluster['pivot_value']} · {cluster['highest_severity']}",
                expanded=False,
            ):
                st.write(cluster["correlation_reason"] + ".")
                st.caption(f"Time span: {cluster['start_time']} → {cluster['end_time']}")
                cluster_alerts = [get_alert(item, DB_PATH) for item in cluster["alert_ids"]]
                cluster_alerts = [item for item in cluster_alerts if item]
                if cluster_alerts:
                    st.dataframe(pd.DataFrame(cluster_alerts)[["alert_id", "timestamp", "event_type", "current_severity", "host", "username", "source_ip"]], use_container_width=True, hide_index=True)
                if st.button("Promote Cluster to Incident Case", key=f"promote_{cluster['cluster_id']}", type="primary"):
                    new_case = create_case_from_alerts(
                        f"Correlated {cluster['pivot_type']} activity — {cluster['pivot_value']}",
                        analyst,
                        "Open",
                        "Validate the shared entity, review the linked alert sequence, and confirm scope.",
                        cluster["alert_ids"],
                        analyst,
                        critical_assets,
                    )
                    record_audit(analyst, "PROMOTE_CORRELATION_CLUSTER", new_case, {"cluster_id": cluster["cluster_id"], "alert_ids": cluster["alert_ids"]})
                    st.success(f"Created incident case {new_case}.")
                    st.rerun()
    else:
        st.info("No candidate clusters found for this time window.")

# ---------------------------------------------------------------------------
# TAB 3 — INCIDENT CASE MANAGER & TIMELINE
# ---------------------------------------------------------------------------
with tab_cases:
    st.subheader("Incident Case Manager & Timeline")
    st.markdown("#### Manual Case Creation")
    unassigned_alerts = get_alerts(DB_PATH, unassigned_only=True)
    unassigned_ids = [item["alert_id"] for item in unassigned_alerts]
    with st.form("manual_case_creation"):
        manual_title = st.text_input("Case Title", value="Suspicious activity investigation")
        manual_owner = st.text_input("Case Owner", value=analyst)
        manual_status = st.selectbox("Initial Case Status", CASE_STATUSES, index=0)
        manual_next_action = st.text_area("Next Review Action", value="Review linked alerts, validate scope, and document investigation findings.")
        manual_alert_ids = st.multiselect("Alert IDs to attach", options=unassigned_ids, format_func=lambda item: f"{item} — {next((a.get('event_type') for a in unassigned_alerts if a['alert_id'] == item), '')}")
        if st.form_submit_button("Create Incident Case", type="primary", disabled=not manual_title.strip() or not manual_alert_ids):
            new_case = create_case_from_alerts(manual_title, manual_owner, manual_status, manual_next_action, manual_alert_ids, analyst, critical_assets)
            st.success(f"Created {new_case}.")
            st.rerun()
    st.divider()
    cases_for_ui = get_cases(DB_PATH)
    if not cases_for_ui:
        st.info("No incident cases exist yet. Promote a correlation cluster above or create a case using the form in this workspace.")
    else:
        case_options = [item["case_id"] for item in cases_for_ui]
        chosen_case_id = st.selectbox("Select Incident Case", case_options, format_func=lambda item: f"{item} — {next((c.get('title') for c in cases_for_ui if c['case_id'] == item), '')}")
        case_record = get_case(chosen_case_id, DB_PATH)
        case_alerts = get_case_alerts(chosen_case_id, DB_PATH)
        case_notes = get_notes("case", chosen_case_id, DB_PATH)
        if case_record:
            saved_risk = calculate_case_risk_score(case_alerts, critical_assets=critical_assets)
            score_cols = st.columns(4)
            score_cols[0].metric("Case Risk Score", f"{int(case_record.get('risk_score') or 0)}/100")
            score_cols[1].metric("Priority Tier", saved_risk["priority_tier"])
            score_cols[2].metric("Linked Alerts", len(case_alerts))
            score_cols[3].metric("Case Notes", len(case_notes))
            st.markdown(f"### {case_record.get('title')}")
            with st.expander("Explainable Risk Point Breakdown", expanded=True):
                st.code(case_record.get("risk_breakdown") or saved_risk["risk_breakdown"], language="text")

            left, right = st.columns(2)
            with left:
                with st.form(f"case_update_{chosen_case_id}"):
                    current_status = str(case_record.get("status") or "Open")
                    statuses = list(CASE_STATUSES)
                    if current_status not in statuses:
                        statuses.append(current_status)
                    case_status = st.selectbox("Case Status", statuses, index=statuses.index(current_status))
                    case_owner = st.text_input("Owner", value=case_record.get("owner") or "")
                    next_action = st.text_area("Next Review Action", value=case_record.get("next_review_action") or "")
                    if st.form_submit_button("Update Case"):
                        update_case(chosen_case_id, {"status": case_status, "owner": case_owner, "next_review_action": next_action, "updated_at": utc_now()}, DB_PATH, actor=analyst)
                        record_audit(analyst, "UPDATE_CASE", chosen_case_id, {"status": case_status, "owner": case_owner, "next_review_action": next_action})
                        st.success("Case metadata updated.")
                        st.rerun()
            with right:
                st.markdown("#### Link Additional Alerts")
                unlinked = get_alerts(DB_PATH, unassigned_only=True)
                extra_ids = st.multiselect("Unassigned Alert IDs", [item["alert_id"] for item in unlinked], key=f"link_alerts_{chosen_case_id}")
                if st.button("Link Selected Alerts", disabled=not extra_ids, key=f"link_button_{chosen_case_id}"):
                    changed = attach_alerts_to_case(chosen_case_id, extra_ids, DB_PATH)
                    recalculate_case_for_assets(chosen_case_id, critical_assets, analyst)
                    record_audit(analyst, "LINK_ALERTS_TO_CASE", chosen_case_id, {"alert_ids": extra_ids, "linked_count": changed})
                    st.success(f"Linked {changed} alert(s); risk score recalculated.")
                    st.rerun()
                if case_alerts:
                    unlink_id = st.selectbox("Alert to unlink", [item["alert_id"] for item in case_alerts], key=f"unlink_alert_{chosen_case_id}")
                    if st.button("Unlink Selected Alert", key=f"unlink_button_{chosen_case_id}"):
                        remove_alert_from_case(unlink_id, DB_PATH, case_id=chosen_case_id, actor=analyst)
                        recalculate_case_for_assets(chosen_case_id, critical_assets, analyst)
                        record_audit(analyst, "UNLINK_ALERT_FROM_CASE", chosen_case_id, {"alert_id": unlink_id})
                        st.success("Alert unlinked and risk recalculated.")
                        st.rerun()

            st.markdown("#### Linked Alert Evidence")
            if case_alerts:
                st.dataframe(pd.DataFrame(case_alerts)[["alert_id", "timestamp", "timestamp_valid", "event_type", "current_severity", "classification", "host", "username", "sha256_hash"]], use_container_width=True, hide_index=True)
            else:
                st.info("No alerts are currently attached to this case.")

            st.markdown("#### Case Investigation Notes")
            with st.form(f"case_note_form_{chosen_case_id}"):
                case_note_text = st.text_area("Add timestamped case note", placeholder="Document investigation activity and decisions…")
                if st.form_submit_button("Save Case Note", disabled=not case_note_text.strip()):
                    add_note("case", chosen_case_id, analyst, case_note_text.strip(), utc_now(), DB_PATH)
                    record_audit(analyst, "ADD_CASE_NOTE", chosen_case_id, {"note": case_note_text.strip()})
                    st.success("Case note saved.")
                    st.rerun()
            render_note_list(case_notes)

            st.markdown("#### Chronological Case Timeline")
            timeline_data = build_case_timeline(chosen_case_id, DB_PATH)
            missing_records = timeline_data.get("warning_section", {}).get("records", [])
            if missing_records:
                with st.expander(f"⚠️ {timeline_data['warning_section'].get('title', 'Missing / Unverified Timestamp Records')} ({len(missing_records)})", expanded=True):
                    st.warning("These evidence records are preserved but are not assigned a timestamp-based order.")
                    st.dataframe(pd.DataFrame(missing_records), use_container_width=True, hide_index=True)
            ordered_records = timeline_data.get("timeline", [])
            if ordered_records:
                st.dataframe(pd.DataFrame(ordered_records), use_container_width=True, hide_index=True)
            else:
                st.info("No timestamp-verified timeline records are available.")

            st.markdown("#### Download Investigation Reports")
            report_cols = st.columns(4)
            safe_id = "".join(char if char.isalnum() or char in "-_" else "_" for char in chosen_case_id)
            export_actions = [
                ("Markdown Dossier", "md", "text/markdown", ".md"),
                ("Technical HTML Dossier", "techhtml", "text/html", ".html"),
                ("JSON Dossier", "json", "application/json", ".json"),
                ("Executive HTML Brief", "html", "text/html", ".html"),
            ]
            for col, (label, kind, mime, suffix) in zip(report_cols, export_actions):
                state_key = f"case_report_{kind}_{safe_id}"
                with col:
                    if st.button(f"Prepare {label}", key=f"prepare_report_{kind}_{safe_id}"):
                        if kind == "md":
                            artifact = export_technical_dossier_md(chosen_case_id, DB_PATH, actor=analyst)
                        elif kind == "techhtml":
                            artifact = export_technical_dossier_html(chosen_case_id, DB_PATH, actor=analyst)
                        elif kind == "json":
                            artifact = export_technical_dossier_json(chosen_case_id, DB_PATH, actor=analyst)
                        else:
                            artifact = export_executive_brief_html(chosen_case_id, DB_PATH, actor=analyst, playbook_path=PLAYBOOK_PATH)
                        st.session_state[state_key] = artifact
                        st.success(f"{label} prepared; export event written to the audit trail.")
                    if state_key in st.session_state:
                        st.download_button(
                            f"Download {kind.upper()}",
                            data=st.session_state[state_key],
                            file_name=f"{safe_id}_{'executive_brief' if kind == 'html' else 'technical_dossier'}{suffix}",
                            mime=mime,
                            key=f"download_report_{kind}_{safe_id}",
                        )
            st.download_button("Download Linked Alerts CSV", alerts_to_csv(case_alerts), file_name=f"{safe_id}_alerts.csv", mime="text/csv")

# ---------------------------------------------------------------------------
# TAB 4 — AUDIT TRAIL & DATA QUALITY
# ---------------------------------------------------------------------------
with tab_audit:
    st.subheader("Audit Trail & Data Quality")
    audit_rows = get_audit_logs(DB_PATH, limit=5000)
    audit_search = st.text_input("Search audit trail (actor, action, target, details)")
    audit_filtered = audit_rows
    if audit_search.strip():
        query = audit_search.casefold().strip()
        audit_filtered = [row for row in audit_rows if query in " ".join(str(row.get(key) or "") for key in ("timestamp", "actor", "action", "target_id", "details")).casefold()]
    chain_status = verify_audit_chain(DB_PATH)
    if chain_status["valid"]:
        st.success(f"Audit hash chain verified: {chain_status['checked']} event(s). {chain_status['reason']}")
    else:
        st.error(f"Audit integrity check failed at log {chain_status['failed_log_id']}: {chain_status['reason']}")
    st.caption(f"Showing {len(audit_filtered)} of {len(audit_rows)} audit event(s). The audit table is append-only in the database and read-only in this interface.")
    if audit_filtered:
        st.dataframe(pd.DataFrame(audit_filtered), use_container_width=True, hide_index=True)
    else:
        st.info("No audit events match the search.")

    st.divider()
    st.markdown("#### Data Quality Findings")
    quality_rows: list[dict[str, Any]] = []
    for alert in all_alerts:
        try:
            raw = json.loads(alert.get("raw_json") or "{}")
        except json.JSONDecodeError:
            raw = {}
        blank_fields = [key for key, value in raw.items() if value is None or (isinstance(value, str) and not value.strip())]
        invalid_timestamp = int(alert.get("timestamp_valid") or 0) != 1
        invalid_ip = int(alert.get("source_ip_valid", 1) or 0) != 1
        if invalid_timestamp or blank_fields or invalid_ip:
            quality_rows.append({
                "alert_id": alert.get("alert_id"),
                "timestamp": alert.get("timestamp"),
                "timestamp_valid": alert.get("timestamp_valid"),
                "host": alert.get("host"),
                "username": alert.get("username"),
                "source_ip": alert.get("source_ip"),
                "issues": "; ".join((["Missing / invalid timestamp"] if invalid_timestamp else []) + ([f"Blank fields: {', '.join(blank_fields)}"] if blank_fields else []) + (["Malformed IPv4/IPv6 source_ip"] if invalid_ip else [])),
            })
    if quality_rows:
        st.warning(f"{len(quality_rows)} alert(s) have timestamp or blank-field quality findings.")
        st.dataframe(pd.DataFrame(quality_rows), use_container_width=True, hide_index=True)
    else:
        st.success("No missing/invalid timestamps or blank source fields were detected in the imported records.")
