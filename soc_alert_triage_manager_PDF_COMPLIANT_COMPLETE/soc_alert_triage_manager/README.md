# SOC Alert Triage & Incident Case Manager

A local, offline SOC analyst workstation built with **Python, Streamlit, Pandas, Plotly, and SQLite**. This project is aligned to the University of East London / European Universities in Egypt CyberOps Project 1 requirements supplied with the assignment.

The application is a coursework and demonstration platform using synthetic security alerts only. It is not a production SIEM, does not connect to real security appliances, and does not perform host isolation, firewall blocking, or other automated containment.

## 1. Compliance and operating boundaries

- **Offline application:** application code makes no external API, threat-intelligence, SIEM, EDR, firewall, or other network requests.
- **Synthetic information only:** bundled records use fictional users/hosts and documentation/private IP ranges. No real company or personal data is bundled.
- **Human-in-the-loop:** recommendations and playbooks are guidance for analyst review. The application does not execute containment actions.
- **Local persistence:** case, alert, note, and audit data are held in `soc_triage.db` beside `app.py`.
- **Evidence integrity:** original parsed alert rows are preserved as JSON and fingerprinted with SHA-256. The audit log is append-only through SQLite triggers and protected by a verifiable hash chain. This is tamper-evident local logging, not a guarantee against an administrator who can directly replace the database file or application.
- **Privacy-friendly Streamlit configuration:** anonymous usage-statistics collection is disabled in `.streamlit/config.toml`.

Installing Python packages may require an approved package repository or approved offline wheel bundle. The running application itself does not access the network. Follow your institution's device policy; do not disable or bypass application-control restrictions.

## 2. Project structure

```text
soc_alert_triage_manager/
├── app.py
├── requirements.txt
├── README.md
├── COMPLIANCE_MATRIX.md
├── START_HERE.txt
├── database.py                    # PDF-named import facade
├── ingestion.py                   # PDF-named import facade
├── correlation_engine.py          # PDF-named import facade
├── triage_logic.py                # PDF-named import facade
├── case_manager.py                # PDF-named import facade
├── install_dependencies.bat
├── run_app.bat
├── .gitignore
├── .streamlit/
│   └── config.toml
├── core/
│   ├── __init__.py
│   ├── database.py                # Canonical five-table SQLite implementation
│   ├── ingestion.py               # CSV/JSON validation, normalisation and SHA-256
│   ├── correlation.py             # Time-window clustering and entity blast radius
│   ├── correlation_engine.py      # PDF-named facade
│   ├── scoring.py                 # Transparent deterministic case scoring
│   ├── triage_logic.py            # Filtering, entity pivot and SLA facade
│   ├── filters.py                 # Reusable multi-criteria filters
│   ├── case_manager.py            # PDF-named lifecycle/report facade
│   └── reporting.py               # Timeline, Markdown/HTML/JSON and executive brief
├── knowledge_base/
│   └── mitre_playbooks.json       # Ten local offline event-type playbooks
├── data/
│   ├── __init__.py
│   ├── synthetic_alerts.csv       # 36-record demonstration dataset
│   ├── synthetic_alerts.json     # Same 36 records in JSON format
│   ├── mitre_playbooks.json       # Copy retained for compatibility
│   ├── sample_alerts.csv          # Compatibility copy of demo CSV
│   ├── sample_alerts.json         # Compatibility copy of demo JSON
│   └── generate_sample_data.py
└── tests/
    ├── test_suite.py
    └── fixtures/
        ├── tc01_valid_30_alerts.csv
        └── tc01_valid_30_alerts.json
```

The SQLite database is created automatically on first startup and is intentionally not bundled. The sidebar maintenance control supports a clean operational-data reset without deleting the audit trail. The root-level Python modules are small facades that expose the module names used in the university brief; the canonical implementations are in `core/`.

## 3. Requirements

- Python 3.10 or newer
- Streamlit 1.36 or newer
- Pandas 2.0 or newer
- Plotly 5.18 or newer
- pytest 8.0 or newer (for the test command; `unittest` is part of Python)

Dependencies are listed in `requirements.txt`.

## 4. Clean installation and run

Extract the ZIP into a new directory. Open PowerShell in the directory containing `app.py`.

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

The included `install_dependencies.bat` and `run_app.bat` provide convenience alternatives.

### macOS / Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py
```

Streamlit displays a local URL in the terminal. The app listens locally; no external service is required. If Plotly is unavailable, the Overview uses Streamlit's native chart fallback, but Plotly is still declared as a project dependency and is used for the interactive charts when installed.

## 5. Streamlit workspaces

The university PDF specifies four dedicated workspaces; the application uses these four tabs.

### Tab 1 — SOC Executive Overview & KPIs

- Total Alerts, Unclassified Queue, True Positives, Open Cases, and P1 Critical Cases.
- Alerts by Severity, Classification Breakdown, and Top Targeted Hosts charts.
- SLA response governance: On Track, At Risk, Breached, and First Response Met.
- Smart correlation suggestions with a one-click Promote Cluster to Incident Case action.

### Tab 2 — Alert Triage & Entity Inspector

- Search and independent filters for date/time, severity, host, username, source IP, classification, and status.
- Queue includes SLA status and linked-case information.
- Alert Inspector displays normalized fields, the preserved raw source row, SHA-256 evidence fingerprint, MITRE tactic/technique, and the three false-positive verification checks from the local playbook.
- Analysts can update classification, analyst severity, and workflow status; add timestamped notes; and pivot on host, username, or source IP to view the entity blast radius.

### Tab 3 — Incident Case Manager & Attack Timeline

- Create a case manually in this workspace or promote an automatically detected correlation cluster from the Overview.
- View and update case title, owner, status, risk score/tier, risk breakdown, and next review action.
- Link and unlink alerts using the relational `case_alerts` table.
- Add case-level and alert-level investigation notes.
- View the chronological timeline. Records with missing/unverified timestamps are isolated in a warning section and are not assigned a guessed order.
- Download the Technical Markdown Dossier, Technical HTML Dossier, JSON Dossier, and Executive HTML Brief.

### Tab 4 — Audit Log & Data Health

- Searchable audit records including analyst, action, entity, old value, new value, timestamp, previous hash, and entry hash.
- Verify the audit hash chain and report an integrity failure if a row has been changed or removed.
- Review alerts with missing/invalid timestamps, blank optional source fields, or malformed source IP syntax.

### Sidebar controls

- **Active Analyst Name:** attributed to analyst notes and UI audit events.
- **File Uploader:** accepts one or more local CSV/JSON files.
- **Load Built-in Demo Dataset:** imports the complete 36-record synthetic CSV dataset.
- **Critical Assets:** editable comma-separated hostnames. Default: `FIN-SRV-01, DC-01, DB-PROD-01`. Case scores are recalculated for the configured set during app runs.
- **Database Maintenance:** an explicit confirmation control clears local alerts, cases, and notes while preserving the append-only audit history and recording the reset event.

## 6. Data model and normalisation

The canonical SQLite model contains the five tables specified in the PDF:

1. `alerts`
2. `cases`
3. `case_alerts`
4. `notes`
5. `audit_log`

`case_alerts` is the authoritative many-to-many case/alert relationship with a unique `(case_id, alert_id)` pair, `linked_by`, and `linked_at`. A small number of compatibility columns are retained in the `alerts`, `cases`, `notes`, and `audit_log` tables to support earlier project module interfaces and older database migration. The canonical PDF fields are present.

### Alert ingestion

The required ingestion fields are `alert_id`, `timestamp`, `source`, `event_type`, `description`, and `severity_hint`. `username`, `host`, and `source_ip` are optional.

- Valid timestamps are normalized to UTC `YYYY-MM-DDTHH:MM:SSZ`.
- Missing or malformed timestamps are retained with `timestamp_valid = 0`; their raw value is preserved and a quality warning is produced.
- Blank usernames become `Unknown`; blank hosts become `UNKNOWN`; blank source IPs become `N/A`.
- Hostnames are trimmed and uppercased for consistent correlation.
- Source IPs are validated with Python's `ipaddress` module. Invalid strings are retained for review and marked with `source_ip_valid = 0`.
- Severity is normalized to `Low`, `Medium`, `High`, or `Critical`.
- Event types map to the local MITRE ATT&CK knowledge base; unknown event types are marked `Unmapped`.
- `raw_record_json` preserves the original parsed row, and `raw_hash_sha256` is SHA-256 of that stored JSON string.
- Duplicate `alert_id` records are skipped; existing analyst decisions/evidence are not overwritten.

The data dictionary in the PDF describes username, host, and source IP as optional. This implementation therefore validates the six mandatory fields and reports optional-field quality issues instead of rejecting those rows.

## 7. Bundled synthetic scenario

`data/synthetic_alerts.csv` and `data/synthetic_alerts.json` each contain 36 synthetic alerts. The built-in sample includes:

- A coordinated **five-stage** sequence involving user `a.hassan` and host `FIN-LAPTOP-12` within 36 minutes: phishing attachment, suspicious PowerShell, privilege escalation, SMB lateral movement, and unusual outbound DNS.
- More than six benign/authorized administration or scanning examples clearly described as false positives.
- Missing and malformed timestamp rows.
- Blank optional username, host, and source IP values.
- Documentation/private-use IP addresses only (RFC 5737 / RFC 1918 ranges).

For the PDF's TC-01 test matrix, `tests/fixtures/tc01_valid_30_alerts.csv` and `.json` are exact 30-record acceptance fixtures. They are separate from the 36-record built-in demo dataset, satisfying the PDF's 30+ curated dataset requirement while allowing TC-01 to assert exactly 30 imported records.

Regenerate the data files with:

```powershell
.\.venv\Scripts\python.exe data\generate_sample_data.py
```

## 8. MITRE ATT&CK playbooks

`knowledge_base/mitre_playbooks.json` contains ten offline `event_type` mappings. Each entry provides a MITRE tactic and technique ID/name, exactly three false-positive verification checks, and two containment recommendations. The alert inspector displays the checks and recommendations for analyst consideration. No action is executed automatically.

## 9. Correlation, risk scoring, and entity pivot

`core/correlation.py` detects unlinked, timestamp-valid alerts sharing a Host, User, or IP inside a configurable time window. Cluster records include the pivot and a plain-English explanation. `get_entity_blast_radius` returns connected alerts, cases, hosts, and users for an analyst pivot.

`core/scoring.py` provides a deterministic, human-readable 0–100 case score using:

- Highest severity: Critical 40, High 30, Medium 15, Low 5.
- Additional alerts: +5 each, capped at +20.
- At least two distinct security sources: +10.
- Any True Positive classification: +15; all False Positive classifications: −20.
- A host matching the configured critical asset list: +15.

Scores are clamped to 0–100 and mapped to P1–P4 tiers. The point breakdown is stored in the case. Link/unlink, classification/severity changes, alert deletion, and case creation trigger recalculation. The analyst's manually entered Next Review Action is preserved.

## 10. SLA response tracking

SLA targets follow the PDF:

| Severity | Initial response target |
|---|---:|
| Critical | 15 minutes |
| High | 60 minutes |
| Medium | 240 minutes |
| Low | 1,440 minutes |

The SLA evaluator calculates due time from ingestion, remaining minutes, At Risk, Breached, and First Response Met status. The first analyst triage action records a first-response timestamp. A severity override before first response recalculates its due time. SLA values are local derived metrics and do not trigger automated response actions.

## 11. Reports and audit integrity

`core/reporting.py` provides:

- `build_case_timeline(case_id)`
- `export_technical_dossier_md(case_id)`
- `export_technical_dossier_html(case_id)`
- `export_technical_dossier_json(case_id)`
- `export_executive_brief_html(case_id)`

The technical dossier includes case metadata, score and breakdown, linked alert evidence and hashes, MITRE mapping, chronological timeline, missing-timestamp warning records, analyst notes, and the case's audit history. The Executive HTML Brief is designed for A4 printing and includes the incident headline, business risk, score breakdown, affected hosts/users, attack sequence with MITRE stages, containment playbook recommendations, and next review action. It is self-contained and uses local embedded CSS.

Every report export is itself recorded as an audit event. Audit records contain analyst name, entity type/ID, action, timestamp, old/new values, and a SHA-256 previous-hash chain. SQLite triggers reject ordinary UPDATE and DELETE statements against `audit_log`; the UI also offers chain verification. This is tamper-evident logging, rather than a claim that local SQLite can resist privileged file replacement.

## 12. Automated verification

All tests use temporary SQLite files and synthetic fixtures. They do not touch the application's default `soc_triage.db`.

### Run pytest

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### Run unittest

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The PDF acceptance scenarios are implemented as follows:

| Test | Verification |
|---|---|
| TC-01 | Import exactly 30 records from valid CSV and JSON fixtures; verify row counts, SHA-256 fingerprints, and UTC `Z` timestamps. |
| TC-02 | Import malformed CSV missing `source` and `severity_hint`; assert clear error and no alert rows persisted. |
| TC-03 | Filter for `FIN-LAPTOP-12` and `High`; assert exact matching alert IDs, then verify classification/status filters compose. |
| TC-04 | Change ALT-1004 to True Positive, override severity, add a note, reconnect to SQLite, and verify persistence plus old/new analyst-attributed audit values. |
| TC-05 | Link four alerts (including one invalid timestamp) and add two notes to `INC-2026-001`; verify chronology and missing timestamp separation. |
| TC-06 | Export the technical dossier and executive brief; compare score, breakdown, MITRE tags, notes, timeline, and next action to database state. |
| TC-07 | Correlate four unlinked `a.hassan` alerts within a 45-minute window, verify the reason, create a populated case, and verify deterministic scoring. |

Additional regression tests verify five-table schema, legacy database migration, append-only/hash-chained audit integrity, timestamp/hostname/IP normalization, ten playbooks, 36-record dataset, duplicate handling, risk recalculation, SLA targets, offline module imports, and export/import audit events.

## 13. Suggested five-minute demonstration

1. Import a malformed CSV and show the explicit missing-column error; then import the 36-record demo dataset.
2. Open Smart Correlation Suggestions and promote the five-stage `a.hassan` / `FIN-LAPTOP-12` chain to a case.
3. Inspect an alert's MITRE mapping and false-positive checklist; pivot on the host or user.
4. Show the reconstructed timeline, the separated missing-timestamp evidence, SLA status, and audit-chain verification.
5. Export and open the Executive Incident Brief and Technical Investigation Dossier.

All demonstration records are synthetic and all data remains local.
