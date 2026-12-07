# Prompt 5 — Full Streamlit Workspace and Acceptance Tests

## Application interface

Replaced the earlier navigation layout with five primary Streamlit tabs:

1. **SOC Overview & KPIs** — total alerts, unclassified queue, True Positives, open cases, P1 cases, and three interactive Plotly charts (severity, classification, and top targeted hosts). A native Streamlit chart fallback remains available when Plotly cannot be imported.
2. **Alert Triage Queue & Inspector** — text, host, username, source-IP, severity, classification, and date-range filtering; selectable alert table; raw source record; SHA-256 hash; MITRE mapping; playbook false-positive checklist; classification/severity/status controls; timestamped analyst notes; and one-click entity pivot.
3. **Smart Correlation & Case Builder** — adjustable time-window clusters, one-click cluster promotion, and manual case creation with title, owner, status, next review action, and selected alerts.
4. **Incident Case Manager & Timeline** — risk score and explanation, status/owner/review-action updates, alert linking/unlinking, case notes, verified chronology, missing-timestamp warning section, and Markdown/JSON/HTML exports.
5. **Audit Trail & Data Quality** — searchable read-only audit log and alerts with malformed timestamps or blank values in the original source rows.

Sidebar controls include Active Analyst Name, CSV/JSON upload, built-in CSV demo import, and critical-asset configuration. Analyst names are recorded for UI-originated notes and audit events.

## Supporting changes

- Added `core/filters.py` so alert filtering is reusable and can be tested outside Streamlit.
- Changed the Streamlit theme to dark mode in `.streamlit/config.toml`.
- Added `pytest` to `requirements.txt`; the suite continues to support standard-library `unittest`.
- Updated README and START_HERE with clean-environment instructions, five-tab usage, and test commands.
- Case risk recalculation preserves analyst-authored `next_review_action` text. Risk score and risk breakdown continue to recalculate as linked alert data changes.

## Verification

- `python -m pytest -q`: 34 passed.
- `python -m unittest discover -s tests -v`: 34 passed.
- Python compile check: all project Python files compile.
- The tests use temporary databases and do not modify the operational local database.

The current build environment did not have Streamlit installed, so the browser UI was not launched here. The app source was compiled successfully and its backend/data workflows were exercised through the test suite. Install dependencies from an approved package source, then run `python -m streamlit run app.py`.
