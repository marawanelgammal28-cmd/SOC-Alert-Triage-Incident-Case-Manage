# Prompt 3 implementation notes

This complete project package includes Prompts 1–3.

## Correlation

- `core.correlation.find_alert_clusters(time_window_minutes=30, min_alerts=2, db_path=None)` queries unlinked alerts and excludes records with invalid timestamps.
- Candidate clusters are created separately for each explicit Host, User, or IP pivot. The full earliest-to-latest span must fit within the configured window.
- Results include a deterministic `cluster_id`, pivot metadata, alert IDs/count, readable time span, highest severity, plain-English `correlation_reason`/`reason`, and UTC start/end timestamps.
- `get_entity_blast_radius(entity_type, entity_value, db_path=None)` expands through shared host/user/IP values and case membership, returning alerts, associated cases, related hosts, users, and IPs.
- The legacy `correlate_alerts` helper remains available for earlier callers.

## Case risk scoring

`core.scoring.calculate_case_risk_score(alerts_list, critical_assets=None)` applies this deterministic formula:

- Highest severity: Critical 40, High 30, Medium 15, Low 5.
- Additional alerts: +5 each, capped at +20.
- Two or more distinct `source` values: +10.
- At least one `True Positive`: +15.
- All alerts `False Positive`: -20.
- Any host in the configured critical-assets list: +15.
- Final score is clamped to 0–100 and assigned P1 - Critical, P2 - High, P3 - Medium, or P4 - Low.

The returned dictionary exposes the integer as both `score` and `risk_score`, a human-readable `breakdown`/`risk_breakdown`, structured `components`, the priority tier, and a next-review action.

## Automatic recalculation

Case risk scores and their breakdowns are recalculated within the same SQLite transaction whenever alerts are inserted/updated with case membership, attached to another case, reclassified, unlinked, or deleted. The UI includes cluster-to-case creation, entity blast-radius pivots, a saved risk explanation on the case page, and an unlink action for case alerts.

## Verification

Run:

```bash
python -m unittest discover -s tests -v
```

Prompt 3 verification result: **21 tests passed**. Python compile checks also passed. The Streamlit browser UI was not launched in the build environment because Streamlit is not installed there; the UI code was syntax-compiled, and the local app remains runnable after installing `requirements.txt` in the user's approved Python environment.
