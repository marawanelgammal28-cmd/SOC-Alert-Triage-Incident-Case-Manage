"""Offline SOC Alert Triage and Incident Case Manager.

Four-workspace analyst UI for alert triage, correlation, case management,
SLA governance, and evidence reporting. All data remains in local files and SQLite; no live
APIs, external lookups, or network calls are made by the application.
"""
from __future__ import annotations

import json
import os
import re
from html import escape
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
    page_title="SOC Alert Triage | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
st.markdown(
    """
    <style>
    :root { --soc-bg:#111B2B; --soc-sidebar:#1D2B3D; --soc-panel:#202F43; --soc-border:#3A4B60; }
    html,body,[data-testid="stAppViewContainer"],.stApp {background:#111B2B!important;color:#F0F4FA!important;}
    [data-testid="stHeader"] {background:rgba(17,27,43,.96)!important;}
    .block-container {padding:1rem 1.5rem 2.2rem!important;max-width:1700px;}
    [data-testid="stSidebar"] {background:linear-gradient(180deg,#1D2B3D,#1A2839)!important;border-right:1px solid #35465A;min-width:225px!important;max-width:225px!important;}
    [data-testid="stSidebar"]>div:first-child {padding-top:1rem;}
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {color:#AEBCCC;}
    .soc-brand {display:flex;align-items:center;gap:10px;padding:5px 6px 17px;border-bottom:1px solid #35465A;margin-bottom:16px;}
    .soc-brand-icon {font-size:25px;color:#BFD0E2;width:28px;}
    .soc-brand-title {font-size:19px;font-weight:800;color:#F3F6FA;line-height:1.1;letter-spacing:-.03em;}
    .soc-brand-sub {font-size:9px;color:#9BAABD;letter-spacing:.14em;margin-top:4px;}
    .soc-nav-heading {font-size:9px;font-weight:800;color:#778BA3;letter-spacing:.14em;text-transform:uppercase;margin:17px 0 6px 9px;}
    [data-testid="stSidebar"] .stButton {margin:0!important;}
    [data-testid="stSidebar"] .stButton button {width:100%;min-height:35px;text-align:left;justify-content:flex-start;border:1px solid transparent;border-radius:7px;padding:6px 10px;background:transparent;color:#D0DAE6;font-size:12px;font-weight:500;box-shadow:none;margin:1px 0!important;}
    [data-testid="stSidebar"] .stButton button:hover {background:#26384D;border-color:#344A63;color:#F5F8FC;}
    [data-testid="stSidebar"] .stButton button[kind="primary"] {background:#2B4158;border-color:#3B5B76;color:#F6FAFF;box-shadow:inset 3px 0 0 #58D4E7;}
    .soc-sidebar-foot {font-size:9px;line-height:1.55;color:#778BA1;border-top:1px solid #35465A;padding:11px 5px 0;margin-top:16px;}
    .soc-top-title {font-size:18px;font-weight:800;color:#F1F5FA;line-height:1.1;}
    .soc-top-sub {font-size:9px;letter-spacing:.1em;color:#91A3B7;margin-top:4px;}
    .soc-top-status {font-size:10px;color:#B8C4D2;white-space:nowrap;text-align:right;padding-top:7px;}
    .soc-top-status span {color:#65DCA8;font-size:13px;margin-right:5px;}
    [data-testid="stTextInput"] input,[data-testid="stTextArea"] textarea,[data-testid="stNumberInput"] input {background:#2A394C!important;border:1px solid #45576D!important;border-radius:8px!important;color:#F0F4F9!important;}
    [data-testid="stTextInput"] input::placeholder {color:#AAB7C6!important;}
    [data-testid="stSelectbox"] div[data-baseweb="select"]>div,[data-testid="stMultiSelect"] div[data-baseweb="select"]>div {background:#243448;border-color:#44576D;border-radius:8px;color:#EEF3F8;}
    [data-testid="stMetric"] {background:#202F43;border:1px solid #3A4B60;padding:12px 14px;border-radius:10px;}
    [data-testid="stMetricLabel"] {color:#AEBCCC!important;}
    [data-testid="stMetricValue"] {color:#F1F5FA!important;}
    [data-testid="stVerticalBlockBorderWrapper"] {background:linear-gradient(145deg,#1F2E42,#1B293B)!important;border:1px solid #3B4C61!important;border-radius:13px!important;}
    [data-testid="stDataFrame"] {border:1px solid #3A4C61;border-radius:9px;overflow:hidden;}
    .stButton button,.stDownloadButton button {border-radius:8px;border:1px solid #465B73;font-weight:650;}
    .stButton button[kind="primary"],.stDownloadButton button[kind="primary"] {background:linear-gradient(100deg,#159DB5,#3477D5);border:0;color:white;}
    h1,h2,h3,h4 {color:#F0F4F9!important;letter-spacing:-.025em;}
    [data-testid="stCaptionContainer"] {color:#A5B2C1;}
    hr {border-color:#35465B!important;}
    .soc-kpi-card {height:178px;display:flex;align-items:center;gap:18px;padding:18px;border-radius:13px;border:1px solid #3A4B60;background:linear-gradient(145deg,#202F43,#1B293B);box-shadow:0 8px 22px rgba(0,0,0,.12);overflow:hidden;}
    .soc-ring {flex:0 0 114px;width:114px;height:114px;border-radius:50%;display:grid;place-items:center;position:relative;background:conic-gradient(var(--ring-color) calc(var(--ring-pct)*1%),#39495D 0);}
    .soc-ring:before {content:"";position:absolute;inset:8px;background:#1D2B3D;border-radius:50%;border:1px solid #35465A;}
    .soc-ring-center {z-index:1;color:#DDE6F0;font-size:11px;font-weight:700;}
    .soc-kpi-copy {min-width:0;}
    .soc-kpi-label {font-size:13px;color:#F0F4FA;font-weight:550;}
    .soc-kpi-value {font-size:37px;font-weight:800;letter-spacing:-.045em;line-height:1.15;margin-top:4px;}
    .soc-kpi-detail {font-size:11px;color:#A9B5C4;margin-top:4px;}
    .soc-row-gap {height:16px;}
    .soc-panel-title {font-size:15px;font-weight:750;color:#F0F4FA;margin:0 0 9px;}
    .soc-progress-item {margin:12px 0 15px;}
    .soc-progress-label {display:flex;justify-content:space-between;align-items:center;font-size:12px;color:#E4EAF2;margin-bottom:5px;}
    .soc-progress-label strong {font-size:12px;color:#F2F5F9;}
    .soc-progress-track {height:7px;background:#3A4A5F;border-radius:10px;overflow:hidden;}
    .soc-progress-fill {height:100%;border-radius:10px;}
    .soc-activity-row {display:flex;align-items:flex-start;gap:10px;padding:10px 0;border-bottom:1px solid rgba(65,83,105,.58);}
    .soc-activity-row:last-child {border-bottom:0;}
    .soc-activity-dot {flex:0 0 8px;width:8px;height:8px;border-radius:50%;margin-top:5px;}
    .soc-activity-main {flex:1;min-width:0;}
    .soc-activity-action {font-size:12px;color:#E7EDF5;font-weight:500;line-height:1.35;}
    .soc-activity-meta {font-size:10px;color:#A4B2C2;margin-top:3px;}
    .soc-activity-time {font-size:9px;color:#8FA0B4;white-space:nowrap;text-align:right;max-width:115px;}
    .soc-health-item {display:flex;flex-direction:column;align-items:center;gap:7px;padding:8px 0 3px;}
    .soc-health-ring {width:70px;height:70px;border-radius:50%;display:grid;place-items:center;position:relative;background:conic-gradient(var(--ring-color) calc(var(--ring-pct)*1%),#3B4B60 0);}
    .soc-health-ring:before {content:"";position:absolute;inset:6px;border-radius:50%;background:#1D2B3D;border:1px solid #35465A;}
    .soc-health-ring span {z-index:1;color:var(--ring-color);font-size:13px;font-weight:750;}
    .soc-health-label {font-size:10px;color:#E5EBF3;text-align:center;line-height:1.2;}
    .soc-empty-chart {height:205px;display:flex;align-items:center;justify-content:center;color:#A9B6C5;font-size:12px;text-align:center;}
    @media(max-width:1050px){.block-container{padding:1rem!important}.soc-kpi-card{height:150px;gap:12px;padding:13px}.soc-ring{flex-basis:92px;width:92px;height:92px}.soc-kpi-value{font-size:29px;}}
    @media(max-width:700px){[data-testid="stSidebar"]{min-width:190px!important;max-width:190px!important}.soc-top-status{display:none}.soc-kpi-card{height:132px}.soc-ring{flex-basis:78px;width:78px;height:78px}.soc-kpi-value{font-size:25px;}}
    </style>
    """,
    unsafe_allow_html=True,
)
init_db(DB_PATH)
playbooks = load_playbooks()

if "analyst_name" not in st.session_state:
    st.session_state["analyst_name"] = "SOC Analyst"
if "critical_assets_text" not in st.session_state:
    st.session_state["critical_assets_text"] = "FIN-SRV-01, DC-01, DB-PROD-01"
if "soc_page" not in st.session_state:
    st.session_state["soc_page"] = "Dashboard"


def _soc_percent(part: int | float, total: int | float) -> int:
    if not total:
        return 0
    return max(0, min(100, round((float(part) / float(total)) * 100)))


def _soc_ring_card(label: str, value: int, detail: str, percent: int, color: str, center: str) -> None:
    st.markdown(
        f"""
        <div class="soc-kpi-card">
          <div class="soc-ring" style="--ring-pct:{max(0,min(100,int(percent)))};--ring-color:{color}">
            <div class="soc-ring-center">{escape(center)}</div>
          </div>
          <div class="soc-kpi-copy">
            <div class="soc-kpi-label">{escape(label)}</div>
            <div class="soc-kpi-value" style="color:{color}">{value:,}</div>
            <div class="soc-kpi-detail">{escape(detail)}</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _soc_progress(label: str, percent: int, color: str) -> None:
    percent = max(0, min(100, int(percent)))
    st.markdown(
        f"""
        <div class="soc-progress-item">
          <div class="soc-progress-label"><span>{escape(label)}</span><strong>{percent}%</strong></div>
          <div class="soc-progress-track"><div class="soc-progress-fill" style="width:{percent}%;background:{color}"></div></div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _soc_health(label: str, percent: int, color: str) -> None:
    percent = max(0, min(100, int(percent)))
    st.markdown(
        f"""
        <div class="soc-health-item">
          <div class="soc-health-ring" style="--ring-pct:{percent};--ring-color:{color}"><span>{percent}%</span></div>
          <div class="soc-health-label">{escape(label)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _soc_nav(label: str, page: str, key: str) -> None:
    active = st.session_state.get("soc_page", "Dashboard") == page
    if st.button(label, key=key, type="primary" if active else "secondary", use_container_width=True):
        st.session_state["soc_page"] = page
        st.rerun()


with st.sidebar:
    st.markdown(
        '<div class="soc-brand"><div class="soc-brand-icon">☷</div><div><div class="soc-brand-title">Dashboard</div><div class="soc-brand-sub">SOC ALERT TRIAGE</div></div></div>',
        unsafe_allow_html=True,
    )
    _soc_nav("▦   Dashboard", "Dashboard", "soc_nav_dashboard")
    _soc_nav("♧   Alerts", "Alerts", "soc_nav_alerts")
    _soc_nav("⌕   Alert Investigation", "Alert Investigation", "soc_nav_investigation")
    st.markdown('<div class="soc-nav-heading">Incidents</div>', unsafe_allow_html=True)
    _soc_nav("▤   Incident Details", "Incident Details", "soc_nav_incident_details")
    _soc_nav("◈   Investigation Results", "Investigation Results", "soc_nav_results")
    _soc_nav("▦   Financial Impact Assessment", "Financial Impact Assessment", "soc_nav_financial")
    _soc_nav("▧   Generate Report", "Generate Report", "soc_nav_reports")
    st.markdown('<div class="soc-nav-heading">Analysis</div>', unsafe_allow_html=True)
    _soc_nav("⌁   Analytics", "Analytics", "soc_nav_analytics")
    st.markdown('<div class="soc-nav-heading">Configuration</div>', unsafe_allow_html=True)
    _soc_nav("⚙   Settings", "Settings", "soc_nav_settings")
    with st.expander("Analyst & data controls", expanded=False):
        analyst = st.text_input("Active Analyst Name", key="analyst_name").strip() or "SOC Analyst"
        uploaded_files = st.file_uploader("Import alert files (CSV / JSON)", type=["csv", "json"], accept_multiple_files=True, key="soc_file_upload")
        if st.button("Import Uploaded File(s)", use_container_width=True, disabled=not uploaded_files, key="soc_import_files"):
            outcomes = [ingest_uploaded_bytes(item.name, item.getvalue(), DB_PATH, actor=analyst) for item in uploaded_files]
            st.session_state["last_ingestion_results"] = outcomes
            for outcome in outcomes:
                record_audit(analyst, "IMPORT_UPLOADED_FILE", outcome.get("file_name", "uploaded"), outcome)
            st.rerun()
        if st.button("Load Built-in Demo Dataset", type="primary", use_container_width=True, key="soc_load_demo"):
            outcome = ingest_file(DATA_DIR / "synthetic_alerts.csv", DB_PATH, actor=analyst)
            st.session_state["last_ingestion_results"] = [outcome]
            record_audit(analyst, "LOAD_BUILTIN_DEMO_DATASET", "synthetic_alerts.csv", outcome)
            st.rerun()
        st.divider()
        critical_assets_text = st.text_input("Critical Assets (comma-separated)", help="These hosts receive the +15 critical-asset bonus in case risk scores.", key="critical_assets_text")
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
        st.caption(f"Local database: {DB_PATH.name}")
        st.caption("No live APIs, external lookups, or network calls are used.")

    analyst = str(st.session_state.get("analyst_name") or "SOC Analyst").strip() or "SOC Analyst"
    critical_assets_text = str(st.session_state.get("critical_assets_text") or "FIN-SRV-01, DC-01, DB-PROD-01")
    critical_assets = parse_critical_assets(critical_assets_text)
    st.markdown('<div class="soc-sidebar-foot">LOCAL SQLITE STORAGE<br>NO EXTERNAL THREAT-INTEL API REQUIRED<br>SYNTHETIC TRAINING DATA</div>', unsafe_allow_html=True)

title_col, search_col, status_col = st.columns([1.0, 2.3, 1.0])
with title_col:
    st.markdown('<div class="soc-top-title">SOC Operations</div><div class="soc-top-sub">ALERT TRIAGE / INCIDENT RESPONSE</div>', unsafe_allow_html=True)
with search_col:
    with st.form("soc_global_search_form"):
        q_col, b_col = st.columns([5.0, 1.0])
        with q_col:
            global_query = st.text_input("Global search", placeholder="Search alerts, IPs, CVEs, users...", label_visibility="collapsed", key="soc_global_query")
        with b_col:
            search_submitted = st.form_submit_button("Search", use_container_width=True)
    if search_submitted and global_query.strip():
        st.session_state["alert_search_text"] = global_query.strip()
        st.session_state["soc_page"] = "Alert Investigation"
        st.rerun()
with status_col:
    st.markdown('<div class="soc-top-status"><span>●</span> LOCAL DATABASE CONNECTED</div>', unsafe_allow_html=True)
st.markdown('<div style="height:1px;background:#334359;margin:0 0 20px"></div>', unsafe_allow_html=True)
active_page = st.session_state.get("soc_page", "Dashboard")


if "last_ingestion_results" in st.session_state:
    for ingestion_result in st.session_state.pop("last_ingestion_results"):
        with st.container():
            show_ingestion_summary(ingestion_result)

all_alerts = get_alerts_with_sla(DB_PATH)
all_cases = get_cases(DB_PATH)

# Sidebar navigation selects one analyst workspace at a time.
# ---------------------------------------------------------------------------
# DASHBOARD — REFERENCE-STYLE SOC OVERVIEW
# ---------------------------------------------------------------------------
if active_page in {"Dashboard", "Analytics"}:
    total_alerts = len(all_alerts)
    critical_count = sum(str(a.get("current_severity") or "").title() == "Critical" for a in all_alerts)
    triaged_count = sum(str(a.get("classification") or "").casefold() in {"true positive", "false positive"} for a in all_alerts)
    triaged_percent = _soc_percent(triaged_count, total_alerts)
    critical_percent = _soc_percent(critical_count, total_alerts)

    k1, k2, k3 = st.columns(3, gap="medium")
    with k1:
        _soc_ring_card("Total Alerts", total_alerts, "All imported alert records", 100 if total_alerts else 0, "#59D4E7", "ALL")
    with k2:
        _soc_ring_card("Critical Threats", critical_count, f"{critical_percent}% of stored alerts", critical_percent, "#EF5D9B", f"{critical_percent}%")
    with k3:
        _soc_ring_card("Triaged Alerts", triaged_count, f"{triaged_percent}% of alerts classified", triaged_percent, "#DCE85C", f"{triaged_percent}%")

    st.markdown("<div class='soc-row-gap'></div>", unsafe_allow_html=True)
    left, right = st.columns([1.04, 1.0], gap="medium")
    with left:
        with st.container(border=True):
            st.markdown("<div class='soc-panel-title'>Alert Volumes</div>", unsafe_allow_html=True)
            st.caption("Verified alert timestamps grouped by UTC hour of day.")
            timestamp_rows = [item for item in all_alerts if int(item.get("timestamp_valid") or 0) == 1 and item.get("timestamp")]
            if timestamp_rows:
                volume_frame = pd.DataFrame(timestamp_rows)
                volume_frame["parsed_timestamp"] = pd.to_datetime(volume_frame["timestamp"], utc=True, errors="coerce")
                volume_frame = volume_frame.dropna(subset=["parsed_timestamp"])
                if not volume_frame.empty:
                    volume_frame["hour"] = volume_frame["parsed_timestamp"].dt.hour
                    total_by_hour = volume_frame.groupby("hour").size().reindex(range(24), fill_value=0)
                    critical_by_hour = volume_frame[volume_frame["current_severity"].astype(str).str.title() == "Critical"].groupby("hour").size().reindex(range(24), fill_value=0)
                    chart_frame = pd.DataFrame({
                        "hour": list(range(24)),
                        "All alerts": total_by_hour.values,
                        "Critical": critical_by_hour.values,
                    })
                    if px is not None:
                        figure = px.line(
                            chart_frame, x="hour", y=["All alerts", "Critical"],
                            color_discrete_map={"All alerts": "#59D4E7", "Critical": "#EF5D9B"},
                        )
                        figure.update_traces(line_shape="spline", line_width=2.5)
                        figure.update_layout(
                            template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                            margin=dict(l=10,r=10,t=8,b=18), height=225, legend=dict(orientation="h",y=1.12,x=0),
                        )
                        figure.update_xaxes(tickmode="array",tickvals=[0,6,12,18,23],ticktext=["00:00","06:00","12:00","18:00","24:00"],gridcolor="#344459")
                        figure.update_yaxes(rangemode="tozero",gridcolor="#344459")
                        st.plotly_chart(figure,use_container_width=True,config={"displayModeBar":False})
                    else:
                        st.line_chart(chart_frame.set_index("hour"),height=225)
                else:
                    st.markdown("<div class='soc-empty-chart'>No verified timestamp values can be plotted.</div>",unsafe_allow_html=True)
            else:
                st.markdown("<div class='soc-empty-chart'>No verified alert timestamps are available yet.</div>",unsafe_allow_html=True)

    sla_summary = get_sla_summary(all_alerts)
    with right:
        with st.container(border=True):
            st.markdown("<div class='soc-panel-title'>Alert Disposition &amp; SLA</div>", unsafe_allow_html=True)
            resolved_count = sum(str(a.get("status") or "").casefold() in {"closed", "resolved"} for a in all_alerts)
            escalated_count = sum(str(a.get("status") or "").casefold() == "escalated" for a in all_alerts)
            false_positive_count = sum(str(a.get("classification") or "").casefold() == "false positive" for a in all_alerts)
            _soc_progress("Resolved / Closed", _soc_percent(resolved_count,total_alerts), "#59D4E7")
            _soc_progress("Escalated", _soc_percent(escalated_count,total_alerts), "#A979E7")
            _soc_progress("False Positive", _soc_percent(false_positive_count,total_alerts), "#7897F2")
            _soc_progress("SLA Met", _soc_percent(sla_summary.get("Met",0),total_alerts), "#F06A70")
            st.caption("Percentages use all stored alerts as the denominator.")

    st.markdown("<div class='soc-row-gap'></div>", unsafe_allow_html=True)
    left, right = st.columns([1.04, 1.0], gap="medium")
    with left:
        with st.container(border=True):
            st.markdown("<div class='soc-panel-title'>Recent Activities</div>", unsafe_allow_html=True)
            recent_events = get_audit_logs(DB_PATH, limit=4)
            if recent_events:
                event_colors = ["#59D4E7","#EF5D9B","#DCE85C","#A979E7"]
                for event_index, event in enumerate(recent_events):
                    actor_text = escape(str(event.get("actor") or "Analyst"))
                    action_text = escape(str(event.get("action") or "Activity"))
                    target_text = escape(str(event.get("target_id") or ""))
                    time_text = escape(str(event.get("timestamp") or ""))
                    color = event_colors[event_index % len(event_colors)]
                    st.markdown(
                        f'<div class="soc-activity-row"><span class="soc-activity-dot" style="background:{color}"></span><div class="soc-activity-main"><div class="soc-activity-action">{action_text}</div><div class="soc-activity-meta">{actor_text} · {target_text}</div></div><div class="soc-activity-time">{time_text}</div></div>',
                        unsafe_allow_html=True,
                    )
            else:
                st.caption("No analyst activity has been recorded yet.")
    with right:
        with st.container(border=True):
            st.markdown("<div class='soc-panel-title'>System Status / Health</div>", unsafe_allow_html=True)
            chain_status = verify_audit_chain(DB_PATH)
            health_cols = st.columns(4)
            health_data = [
                ("SLA On Track", _soc_percent(sla_summary.get("On Track",0), total_alerts), "#EF6A70"),
                ("SLA At Risk", _soc_percent(sla_summary.get("At Risk",0), total_alerts), "#6DE0A8"),
                ("SLA Breached", _soc_percent(sla_summary.get("Breached",0), total_alerts), "#7897F2"),
                ("Audit Chain", 100 if chain_status.get("valid") else 0, "#A979E7"),
            ]
            for health_col, (health_label, health_percent, health_color) in zip(health_cols, health_data):
                with health_col:
                    _soc_health(health_label, health_percent, health_color)
            st.caption("Indicators reflect SOC workflow and audit records, not live network or endpoint telemetry.")

# ---------------------------------------------------------------------------
# TAB 2 — TRIAGE QUEUE & INSPECTOR
# ---------------------------------------------------------------------------
if active_page in {"Alerts", "Alert Investigation"}:
    st.subheader("Alert Triage Queue & Inspector")
    st.caption("Filter and inspect evidence, validate the local playbook checks, and record analyst decisions.")
    hosts = sorted({str(a.get("host")) for a in all_alerts if a.get("host") and str(a.get("host")).casefold() not in {"n/a", "unknown"}})
    users = sorted({str(a.get("username")) for a in all_alerts if a.get("username") and str(a.get("username")).casefold() not in {"n/a", "unknown"}})
    source_ips = sorted({str(a.get("source_ip")) for a in all_alerts if a.get("source_ip") and str(a.get("source_ip")).casefold() not in {"n/a", "unknown"}})
    severities = ["All"] + [item for item in SEVERITIES if any(str(a.get("current_severity")).title() == item for a in all_alerts)]
    classifications = ["All"] + sorted({str(a.get("classification") or "Unclassified") for a in all_alerts})

    f1, f2, f3 = st.columns(3)
    search_text = f1.text_input("Search alert text / ID", key="alert_search_text")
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
if active_page in {"Dashboard", "Investigation Results"}:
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
if active_page in {"Incident Details", "Generate Report"}:
    st.subheader("Generate Incident Reports" if active_page == "Generate Report" else "Incident Case Manager & Timeline")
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

if active_page == "Financial Impact Assessment":
    st.subheader("Financial Impact Assessment")
    st.info("A financial-cost assessment module is not present in this deployed repository version. This navigation entry is included for the requested workspace layout, but no financial estimates are calculated or saved here.")
    st.caption("The incident risk score is a security-priority score and is not a monetary impact estimate.")

# ---------------------------------------------------------------------------
# TAB 4 — AUDIT TRAIL & DATA QUALITY
# ---------------------------------------------------------------------------
if active_page == "Settings":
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
