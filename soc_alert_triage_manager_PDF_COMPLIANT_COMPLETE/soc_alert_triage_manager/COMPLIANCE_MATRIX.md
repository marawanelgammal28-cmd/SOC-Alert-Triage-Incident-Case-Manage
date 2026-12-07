# University PDF Compliance Matrix

This matrix maps the delivered implementation to the requirements in **Project 1: SOC Alert Triage & Incident Case Manager — Enterprise-Grade Engineering Blueprint** (7-page UEL/EUE PDF).

| PDF location | Requirement | Delivered implementation | Verification |
|---|---|---|---|
| Page 1, §1C | 100% offline; synthetic data; human-in-the-loop | No application HTTP/API clients; local SQLite and knowledge base; synthetic users, hosts, documentation/private IPs; no automated containment | Source scan, app configuration, synthetic-data tests |
| Page 2, module map | `app.py` overview, triage, case, audit workspaces | Four Streamlit tabs as specified by PDF | Manual app review / test imports |
| Page 2, module map | CSV/JSON ingestion, schema, UTC timestamps, SHA-256, dedup and quality | `core/ingestion.py`; root `ingestion.py` facade | TC-01, TC-02, normalization tests |
| Page 2 / Page 4 | Five SQLite tables: alerts, cases, case_alerts, notes, audit_log | `core/database.py`; canonical relational `case_alerts` table; root facade `database.py`; legacy migration and confirmed reset preserving audit | Database schema, migration, and reset tests |
| Page 2 / Page 5 | Entity/time alert clustering | `core/correlation.py`, `core/correlation_engine.py` facade | TC-07 and correlation regression tests |
| Page 2 / Page 5 | Filtering, deterministic scoring, SLA evaluator | `core/filters.py`, `core/triage_logic.py`, `core/scoring.py`, database SLA functions | TC-03, score and SLA regression tests |
| Page 2 / Page 5 | Case lifecycle, chronological timeline, dual reports | `core/database.py`, `core/reporting.py`, `core/case_manager.py` facade | TC-05, TC-06 |
| Page 2 / Page 5 | Local MITRE playbooks | `knowledge_base/mitre_playbooks.json` (10 entries; 3 FP checks and 2 containment recommendations each) | Playbook count and mapping tests |
| Page 2 / Page 7 | 30+ synthetic CSV/JSON records; five-stage `a.hassan` / `FIN-LAPTOP-12` chain; false positives and edge cases | `data/synthetic_alerts.csv` and `.json` (36 records each) | Dataset scenario tests |
| Page 3 | Six mandatory fields; optional username/host/IP; UTC `Z`; username `Unknown`; uppercase host; IP syntax validation | Ingestion normalization, data-quality flags | Normalization tests |
| Page 4, FR-1 | Validated multi-format ingestion and persistence | CSV/JSON parser and SQLite insertion | TC-01, TC-02 |
| Page 4, FR-2 | Date, severity, host, username, IP, classification, status, keyword filters | Reusable composable filters and Alert Triage UI | TC-03 |
| Page 4, FR-3 | Classification, severity, status and timestamped analyst notes persist | SQLite mutation functions and analyst attribution | TC-04 |
| Page 4, FR-4 | Cases, link/unlink alerts and case notes | `cases` + `case_alerts` + `notes` | Case lifecycle tests |
| Page 5, FR-5 | Chronological timeline with invalid timestamp isolation and reports | `build_case_timeline`, technical Markdown/HTML and executive HTML | TC-05, TC-06 |
| Page 5, SF-1 | Correlation suggestions and one-click incident creation | Overview cluster cards and promotion action | TC-07 / app workflow |
| Page 5, SF-2 | MITRE mapping and 3-step false-positive checks | Local ten-entry playbook JSON | Playbook tests |
| Page 5, SF-3 | Explainable 0–100 case priority | Deterministic formula and stored priority score/tier/breakdown | Risk formula regression tests |
| Page 5, SF-4 | Entity pivot / blast radius | Host, user, IP pivots across alerts and cases | Entity pivot tests |
| Page 5, SF-5 | Audit trail and SLA targets | Append-only SQLite audit triggers, hash-chain verification, 15m/60m/4h/24h timers and breach states | Audit and SLA tests |
| Page 5, SF-6 | Technical dossier and executive brief | Markdown + HTML + JSON technical dossiers; A4-print-ready executive HTML | TC-06 |
| Pages 5–6, TC-01–TC-07 | Seven verification scenarios | `tests/test_suite.py` uses exact PDF scenario anchors, including 30-row TC-01 fixtures and 4-alert TC-07 scenario | Pytest / unittest |

## Deliberate design notes

1. The bundled demonstration dataset has 36 records to satisfy the PDF's “30+ curated records” architecture requirement. Separate 30-row CSV/JSON fixtures are supplied so TC-01 can verify an exact import count of 30.
2. `case_alerts` is the authoritative relational link table. A legacy `alerts.case_id` compatibility column remains for earlier module APIs and is not used as the canonical relationship source.
3. The audit log is append-only through normal SQLite application access and tamper-evident through a SHA-256 chain. A local SQLite file cannot be guaranteed immutable against a privileged actor who can replace or rewrite the database file outside the application; the UI exposes integrity verification.
4. The Executive HTML brief embeds its CSS and includes print styles for A4. Browser pagination can still vary slightly with printer/browser settings and record length.
