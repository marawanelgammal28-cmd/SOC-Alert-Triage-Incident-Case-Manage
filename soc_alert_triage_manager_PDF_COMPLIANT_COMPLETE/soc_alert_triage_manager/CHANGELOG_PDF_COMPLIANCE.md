# Compliance Revision — University PDF Alignment

This complete replacement package aligns the SOC Alert Triage & Incident Case Manager to the supplied UEL/EUE Project 1 requirements.

## Major changes

- Reworked SQLite into the five-table relational model: `alerts`, `cases`, `case_alerts`, `notes`, and `audit_log`.
- Added root-level module facades matching the PDF's `database.py`, `ingestion.py`, `correlation_engine.py`, `triage_logic.py`, and `case_manager.py` naming.
- Migrated previous four-table project databases into the new relational `case_alerts` model without discarding existing alert/case data.
- Added timestamp raw/normalized columns, source-IP validity flags, severity SLA due/response timestamps, and priority score/tier fields.
- Added append-only SQLite audit triggers, SHA-256 audit hash chaining, chain verification, and a reset control that preserves the audit history.
- Changed ingestion validation to the PDF's six mandatory fields; username, host, and source IP are optional and quality-profiled.
- Normalized valid timestamps to UTC `YYYY-MM-DDTHH:MM:SSZ`, blank username to `Unknown`, hostnames to uppercase, and source IPs through IPv4/IPv6 validation.
- Added a 36-record synthetic CSV and JSON dataset with the five-stage `a.hassan` / `FIN-LAPTOP-12` chain, benign administrative/scanner records, and data-quality edge cases.
- Added exact 30-record CSV/JSON fixtures for TC-01.
- Expanded the local MITRE knowledge base to ten event types, each with three false-positive checks and two containment suggestions.
- Added severity-based SLA targets and on-track/at-risk/breached/first-response-met evaluation.
- Aligned the Streamlit layout to the PDF's four workspaces and placed manual case creation in the Incident Case Manager workspace.
- Added Technical HTML dossier export in addition to Markdown, JSON, and the one-page print-styled Executive HTML Brief.
- Revised tests to reproduce TC-01 through TC-07 and added schema, migration, reset, normalization, SLA, audit integrity, and offline checks.

## Verification

- `pytest`: 25 passed.
- `unittest`: 25 passed.
- Python compile check: passed.
- Data validation: 36 CSV + 36 JSON demo records; 30-row TC-01 CSV/JSON fixtures; 10 playbooks; synthetic IP address validation passed.
- Static offline source scan: no HTTP/network client references detected.
