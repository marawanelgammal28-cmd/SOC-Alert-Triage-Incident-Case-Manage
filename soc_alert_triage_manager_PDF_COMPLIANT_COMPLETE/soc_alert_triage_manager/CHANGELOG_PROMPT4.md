# Prompt 4 — Investigation Reporting and Export Delivery

## Implemented

- Added `build_case_timeline(case_id, db_path=None)`.
  - Combines all alerts linked to a case with case-level analyst notes and notes attached to each linked alert.
  - Sorts records with verified timestamps chronologically in UTC.
  - Places alerts with `timestamp_valid = 0` in a top-level **Missing / Unverified Timestamp Records** warning section.
  - Also isolates analyst notes whose `created_at` value is missing or unparseable so those records are not silently lost or misordered.
- Added `export_technical_dossier_md(...)` and `export_technical_dossier_json(...)`.
  - Include case metadata, executive summary, score and stored point breakdown, linked alerts with SHA-256 and MITRE fields, timeline and warning section, analyst notes, and audit rows related to the case or currently linked alert IDs.
- Added `export_executive_brief_html(...)`.
  - Generates self-contained print-styled HTML with the incident headline, risk tier and score explanation, assets/users, event sequence, relevant local containment playbook steps, and next review action.
  - Uses HTML escaping and embedded CSS; no remote resources are loaded.
- Every successful export function writes its own audit entry before reading the audit history, so the exported technical dossier includes the export event.
- Connected the Cases page to show the timeline and prepare Markdown, JSON, and HTML downloads. Existing CSV and legacy Markdown reporting helpers remain available.

## Audit actions

- `EXPORT_TECHNICAL_DOSSIER_MD`
- `EXPORT_TECHNICAL_DOSSIER_JSON`
- `EXPORT_EXECUTIVE_BRIEF_HTML`

## Verification

- Added timeline coverage for valid and unverified alert timestamps, case notes, and alert notes.
- Added Markdown and JSON dossier content checks.
- Added HTML print-style, content, and escaping checks.
- Added checks that each export is audited and nonexistent cases do not generate export audit entries.
