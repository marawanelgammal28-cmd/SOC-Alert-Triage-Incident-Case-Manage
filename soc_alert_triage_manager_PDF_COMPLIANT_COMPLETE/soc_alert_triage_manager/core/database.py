"""Local SQLite persistence for the SOC Alert Triage & Incident Case Manager.

The canonical relational model follows the university brief (alerts, cases,
case_alerts, notes, audit_log). A small set of legacy alias columns is retained
for compatibility with earlier project modules. All application values use
SQLite placeholders; dynamic identifiers come only from fixed allow-lists.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = PROJECT_ROOT / "soc_triage.db"
SLA_TARGET_MINUTES = {"Critical": 15, "High": 60, "Medium": 240, "Low": 1440}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    timestamp_raw TEXT,
    timestamp_norm TEXT,
    timestamp_valid INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT 'Unknown',
    host TEXT NOT NULL DEFAULT 'UNKNOWN',
    source_ip TEXT NOT NULL DEFAULT 'N/A',
    source_ip_valid INTEGER NOT NULL DEFAULT 1,
    event_type TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    severity_hint TEXT NOT NULL DEFAULT 'Medium',
    analyst_severity TEXT NOT NULL DEFAULT 'Medium',
    classification TEXT NOT NULL DEFAULT 'Unclassified',
    status TEXT NOT NULL DEFAULT 'New',
    mitre_tactic TEXT NOT NULL DEFAULT 'Unmapped',
    mitre_technique TEXT NOT NULL DEFAULT 'Unmapped',
    raw_hash_sha256 TEXT,
    raw_record_json TEXT,
    ingested_at TEXT,
    updated_at TEXT,
    sla_due_at TEXT,
    first_response_at TEXT,
    -- Compatibility aliases retained for earlier UI and library functions.
    timestamp TEXT,
    current_severity TEXT,
    sha256_hash TEXT,
    raw_json TEXT,
    case_id TEXT
);

CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    owner TEXT,
    status TEXT NOT NULL DEFAULT 'Open',
    priority_score INTEGER NOT NULL DEFAULT 0,
    priority_tier TEXT NOT NULL DEFAULT 'P4 - Low',
    executive_summary TEXT,
    next_review_action TEXT,
    created_at TEXT,
    updated_at TEXT,
    -- Compatibility aliases.
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_breakdown TEXT
);

CREATE TABLE IF NOT EXISTS case_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
    linked_by TEXT NOT NULL DEFAULT 'SOC Analyst',
    linked_at TEXT NOT NULL,
    UNIQUE(case_id, alert_id)
);

CREATE TABLE IF NOT EXISTS notes (
    note_id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT REFERENCES alerts(alert_id) ON DELETE CASCADE,
    case_id TEXT REFERENCES cases(case_id) ON DELETE CASCADE,
    author TEXT,
    note_type TEXT NOT NULL DEFAULT 'Triage_Finding',
    note_text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    -- Compatibility aliases.
    target_type TEXT,
    target_id TEXT,
    analyst_name TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    analyst_name TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT,
    action TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT,
    previous_hash TEXT,
    entry_hash TEXT,
    -- Compatibility aliases.
    actor TEXT,
    target_id TEXT,
    details TEXT
);


CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
"""

ALERT_COLUMNS = (
    "alert_id", "timestamp_raw", "timestamp_norm", "timestamp_valid", "source", "username",
    "host", "source_ip", "source_ip_valid", "event_type", "description", "severity_hint", "analyst_severity",
    "classification", "status", "mitre_tactic", "mitre_technique", "raw_hash_sha256",
    "raw_record_json", "ingested_at", "updated_at", "sla_due_at", "first_response_at",
    "timestamp", "current_severity", "sha256_hash", "raw_json", "case_id",
)
ALERT_UPDATABLE_COLUMNS = {
    "analyst_severity", "current_severity", "classification", "status", "mitre_tactic", "mitre_technique",
}
CASE_COLUMNS = (
    "case_id", "title", "owner", "status", "priority_score", "priority_tier", "executive_summary",
    "next_review_action", "created_at", "updated_at", "risk_score", "risk_breakdown",
)
CASE_UPDATABLE_COLUMNS = {
    "title", "owner", "status", "priority_score", "priority_tier", "executive_summary",
    "next_review_action", "updated_at", "risk_score", "risk_breakdown",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=20)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    return connection


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {str(row["name"]) for row in connection.execute(f"PRAGMA table_info({table})").fetchall()}


def _ensure_columns(connection: sqlite3.Connection, table: str, definitions: Mapping[str, str]) -> None:
    existing = _columns(connection, table)
    for name, definition in definitions.items():
        if name not in existing:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def init_db(db_path: str | Path | None = None) -> Path:
    """Initialize/migrate a legacy four-table DB to the five-table brief schema."""
    path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    with closing(get_connection(path)) as con:
        con.executescript(SCHEMA_SQL)
        # Migration-safe additions for databases created by Prompts 1–5.
        _ensure_columns(con, "alerts", {
            "timestamp_raw": "TEXT", "timestamp_norm": "TEXT", "source_ip_valid": "INTEGER DEFAULT 1", "analyst_severity": "TEXT DEFAULT 'Medium'",
            "raw_hash_sha256": "TEXT", "raw_record_json": "TEXT", "ingested_at": "TEXT", "updated_at": "TEXT",
            "sla_due_at": "TEXT", "first_response_at": "TEXT", "timestamp": "TEXT", "current_severity": "TEXT",
            "sha256_hash": "TEXT", "raw_json": "TEXT", "case_id": "TEXT",
        })
        _ensure_columns(con, "cases", {
            "priority_score": "INTEGER DEFAULT 0", "priority_tier": "TEXT DEFAULT 'P4 - Low'",
            "executive_summary": "TEXT", "next_review_action": "TEXT", "risk_score": "INTEGER DEFAULT 0",
            "risk_breakdown": "TEXT",
        })
        _ensure_columns(con, "notes", {
            "alert_id": "TEXT", "case_id": "TEXT", "author": "TEXT", "note_type": "TEXT DEFAULT 'Triage_Finding'",
            "note_text": "TEXT", "created_at": "TEXT", "target_type": "TEXT", "target_id": "TEXT", "analyst_name": "TEXT",
        })
        _ensure_columns(con, "audit_log", {
            "analyst_name": "TEXT", "entity_type": "TEXT", "entity_id": "TEXT", "old_value": "TEXT",
            "new_value": "TEXT", "previous_hash": "TEXT", "entry_hash": "TEXT", "actor": "TEXT",
            "target_id": "TEXT", "details": "TEXT",
        })
        # Only suspend append-only triggers when legacy audit rows genuinely
        # need a one-time migration/hash backfill. Normal application startup
        # must never leave the audit table writable during routine setup.
        audit_needs_migration = con.execute(
            "SELECT 1 FROM audit_log WHERE analyst_name IS NULL OR entity_type IS NULL "
            "OR (entity_id IS NULL AND target_id IS NULL) OR details IS NULL "
            "OR previous_hash IS NULL OR entry_hash IS NULL LIMIT 1"
        ).fetchone() is not None
        if audit_needs_migration:
            con.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
            con.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
        con.executescript("""
        CREATE INDEX IF NOT EXISTS idx_alerts_timestamp_norm ON alerts(timestamp_norm);
        CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
        CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(analyst_severity);
        CREATE INDEX IF NOT EXISTS idx_case_alerts_alert_id ON case_alerts(alert_id);
        CREATE INDEX IF NOT EXISTS idx_case_alerts_case_id ON case_alerts(case_id);
        CREATE INDEX IF NOT EXISTS idx_notes_case ON notes(case_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_notes_alert ON notes(alert_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
        """)
        # Backfill normalized/compatibility columns and migrate old case_id links.
        con.execute("UPDATE alerts SET timestamp_raw = COALESCE(timestamp_raw, timestamp, '')")
        con.execute("UPDATE alerts SET timestamp_norm = COALESCE(timestamp_norm, timestamp, '')")
        con.execute("UPDATE alerts SET timestamp = COALESCE(timestamp, timestamp_norm, timestamp_raw, '')")
        con.execute("UPDATE alerts SET analyst_severity = COALESCE(analyst_severity, current_severity, severity_hint, 'Medium')")
        con.execute("UPDATE alerts SET current_severity = COALESCE(current_severity, analyst_severity, severity_hint, 'Medium')")
        con.execute("UPDATE alerts SET raw_hash_sha256 = COALESCE(raw_hash_sha256, sha256_hash)")
        con.execute("UPDATE alerts SET sha256_hash = COALESCE(sha256_hash, raw_hash_sha256)")
        con.execute("UPDATE alerts SET raw_record_json = COALESCE(raw_record_json, raw_json)")
        con.execute("UPDATE alerts SET raw_json = COALESCE(raw_json, raw_record_json)")
        con.execute("UPDATE alerts SET host = UPPER(TRIM(COALESCE(host, 'UNKNOWN')))")
        con.execute("UPDATE alerts SET username = 'Unknown' WHERE username IS NULL OR TRIM(username) = '' OR username = 'N/A'")
        con.execute("UPDATE cases SET priority_score = COALESCE(priority_score, risk_score, 0)")
        con.execute("UPDATE cases SET risk_score = COALESCE(risk_score, priority_score, 0)")
        # Migrate links from the previous denormalized alerts.case_id column.
        now = utc_now()
        con.execute(
            "INSERT OR IGNORE INTO case_alerts(case_id, alert_id, linked_by, linked_at) "
            "SELECT case_id, alert_id, 'Migration', ? FROM alerts WHERE case_id IS NOT NULL AND TRIM(case_id) <> '' "
            "AND case_id IN (SELECT case_id FROM cases)", (now,)
        )
        # Migrate generic notes to canonical nullable foreign-key fields.
        con.execute("UPDATE notes SET author = COALESCE(author, analyst_name, 'SOC Analyst')")
        con.execute("UPDATE notes SET note_text = COALESCE(note_text, '')")
        con.execute("UPDATE notes SET created_at = COALESCE(created_at, ?)", (now,))
        con.execute("UPDATE notes SET alert_id = target_id WHERE alert_id IS NULL AND lower(COALESCE(target_type,'')) = 'alert'")
        con.execute("UPDATE notes SET case_id = target_id WHERE case_id IS NULL AND lower(COALESCE(target_type,'')) = 'case'")
        # Migrate legacy audit metadata only when required. For a current DB,
        # leave the triggers in place for the entire initialization.
        if audit_needs_migration:
            con.execute("UPDATE audit_log SET analyst_name = COALESCE(analyst_name, actor, 'SOC Analyst')")
            con.execute("UPDATE audit_log SET entity_id = COALESCE(entity_id, target_id)")
            con.execute("UPDATE audit_log SET entity_type = COALESCE(entity_type, CASE WHEN action LIKE '%CASE%' THEN 'Case' WHEN action LIKE '%ALERT%' OR action LIKE '%TRIAGE%' THEN 'Alert' ELSE 'System' END)")
            con.execute("UPDATE audit_log SET details = COALESCE(details, '')")
        con.commit()
        if audit_needs_migration:
            _backfill_audit_hashes(con)
            con.executescript("CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END; CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;")
            con.commit()
    return path


def _audit_payload(row: Mapping[str, Any]) -> str:
    fields = ("log_id", "timestamp", "analyst_name", "entity_type", "entity_id", "action", "old_value", "new_value", "previous_hash")
    return json.dumps({key: row.get(key) for key in fields}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _backfill_audit_hashes(con: sqlite3.Connection) -> None:
    previous = "0" * 64
    rows = con.execute("SELECT * FROM audit_log ORDER BY log_id").fetchall()
    for row in rows:
        record = dict(row)
        if record.get("entry_hash"):
            previous = str(record["entry_hash"])
            continue
        con.execute("UPDATE audit_log SET previous_hash = ? WHERE log_id = ?", (previous, record["log_id"]))
        record["previous_hash"] = previous
        digest = hashlib.sha256(_audit_payload(record).encode("utf-8")).hexdigest()
        con.execute("UPDATE audit_log SET entry_hash = ? WHERE log_id = ?", (digest, record["log_id"]))
        previous = digest


def _insert_audit(
    con: sqlite3.Connection, *, actor: str, action: str, entity_type: str, entity_id: str | None,
    old_value: Any = None, new_value: Any = None, details: Any = None, timestamp: str | None = None,
) -> int:
    stamp = timestamp or utc_now()
    old_text = json.dumps(old_value, ensure_ascii=False, sort_keys=True) if old_value is not None else None
    new_text = json.dumps(new_value, ensure_ascii=False, sort_keys=True) if new_value is not None else None
    details_text = json.dumps(details, ensure_ascii=False, sort_keys=True) if isinstance(details, (Mapping, list, tuple)) else (str(details) if details is not None else "")
    previous_row = con.execute("SELECT entry_hash FROM audit_log ORDER BY log_id DESC LIMIT 1").fetchone()
    previous = str(previous_row["entry_hash"]) if previous_row and previous_row["entry_hash"] else "0" * 64
    next_id_row = con.execute("SELECT COALESCE(MAX(log_id), 0) + 1 AS next_id FROM audit_log").fetchone()
    log_id = int(next_id_row["next_id"])
    hash_record = {
        "log_id": log_id, "timestamp": stamp, "analyst_name": actor or "SOC Analyst",
        "entity_type": entity_type, "entity_id": entity_id, "action": action,
        "old_value": old_text, "new_value": new_text, "previous_hash": previous,
    }
    digest = hashlib.sha256(_audit_payload(hash_record).encode("utf-8")).hexdigest()
    con.execute(
        "INSERT INTO audit_log(log_id,timestamp,analyst_name,entity_type,entity_id,action,old_value,new_value,previous_hash,entry_hash,actor,target_id,details) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (log_id, stamp, actor or "SOC Analyst", entity_type, entity_id, action, old_text, new_text, previous, digest, actor or "SOC Analyst", entity_id, details_text),
    )
    return log_id


def verify_audit_chain(db_path: str | Path | None = None) -> dict[str, Any]:
    """Verify previous-hash linkage and each event digest; report first mismatch."""
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        rows = [dict(row) for row in con.execute("SELECT * FROM audit_log ORDER BY log_id").fetchall()]
    expected_previous = "0" * 64
    for row in rows:
        if row.get("previous_hash") != expected_previous:
            return {"valid": False, "checked": len(rows), "failed_log_id": row["log_id"], "reason": "Previous hash does not match."}
        expected_hash = hashlib.sha256(_audit_payload(row).encode("utf-8")).hexdigest()
        if row.get("entry_hash") != expected_hash:
            return {"valid": False, "checked": len(rows), "failed_log_id": row["log_id"], "reason": "Entry hash does not match."}
        expected_previous = str(row["entry_hash"])
    return {"valid": True, "checked": len(rows), "failed_log_id": None, "reason": "Audit hash chain is intact."}


def _as_dict(row: sqlite3.Row | Mapping[str, Any] | None) -> Optional[dict[str, Any]]:
    return dict(row) if row is not None else None


def _linked_case_id(con: sqlite3.Connection, alert_id: str) -> str | None:
    row = con.execute("SELECT case_id FROM case_alerts WHERE alert_id = ? ORDER BY linked_at DESC, id DESC LIMIT 1", (alert_id,)).fetchone()
    return str(row["case_id"]) if row else None


def _recalculate_case_scores(con: sqlite3.Connection, case_ids: Iterable[str | None], critical_assets: Iterable[str] | None = None) -> None:
    from core.scoring import calculate_case_risk_score
    ids = sorted({str(item).strip() for item in case_ids if item and str(item).strip()})
    for case_id in ids:
        case = con.execute("SELECT case_id FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not case:
            continue
        rows = con.execute(
            "SELECT a.* FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.alert_id WHERE ca.case_id = ? ORDER BY a.alert_id",
            (case_id,),
        ).fetchall()
        alerts = [_compat_alert(dict(row), _linked_case_id(con, str(row["alert_id"]))) for row in rows]
        result = calculate_case_risk_score(alerts, critical_assets=critical_assets)
        updated = utc_now()
        con.execute(
            "UPDATE cases SET priority_score = ?, priority_tier = ?, risk_score = ?, risk_breakdown = ?, "
            "next_review_action = CASE WHEN next_review_action IS NULL OR TRIM(next_review_action) = '' THEN ? ELSE next_review_action END, updated_at = ? WHERE case_id = ?",
            (result["risk_score"], result["priority_tier"], result["risk_score"], result["risk_breakdown"], result["next_review_action"], updated, case_id),
        )


def _compat_alert(record: dict[str, Any], linked_case_id: str | None = None) -> dict[str, Any]:
    record["timestamp"] = record.get("timestamp_norm") or record.get("timestamp") or record.get("timestamp_raw") or ""
    record["current_severity"] = record.get("analyst_severity") or record.get("current_severity") or record.get("severity_hint") or "Medium"
    record["sha256_hash"] = record.get("raw_hash_sha256") or record.get("sha256_hash")
    record["raw_json"] = record.get("raw_record_json") or record.get("raw_json")
    record["case_id"] = linked_case_id or record.get("case_id")
    return record


def _alert_values(alert: Mapping[str, Any]) -> list[Any]:
    now = utc_now()
    raw_timestamp = alert.get("timestamp_raw", alert.get("timestamp", ""))
    norm_timestamp = alert.get("timestamp_norm", alert.get("timestamp", ""))
    severity = alert.get("analyst_severity") or alert.get("current_severity") or alert.get("severity_hint") or "Medium"
    ingested_at = alert.get("ingested_at") or now
    due_at = alert.get("sla_due_at")
    if not due_at:
        ingested_dt = _parse_utc(ingested_at) or datetime.now(timezone.utc)
        due_at = (ingested_dt + timedelta(minutes=SLA_TARGET_MINUTES.get(str(severity).title(), 240))).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = {
        "alert_id": str(alert.get("alert_id") or "").strip(),
        "timestamp_raw": raw_timestamp,
        "timestamp_norm": norm_timestamp,
        "timestamp_valid": int(alert.get("timestamp_valid") or 0),
        "source": alert.get("source") or "",
        "username": alert.get("username") or "Unknown",
        "host": str(alert.get("host") or "UNKNOWN").strip().upper(),
        "source_ip": alert.get("source_ip") or "N/A",
        "source_ip_valid": int(alert.get("source_ip_valid", 1)),
        "event_type": alert.get("event_type") or "",
        "description": alert.get("description") or "",
        "severity_hint": str(alert.get("severity_hint") or "Medium").title(),
        "analyst_severity": str(severity).title(),
        "classification": alert.get("classification") or "Unclassified",
        "status": alert.get("status") or "New",
        "mitre_tactic": alert.get("mitre_tactic") or "Unmapped",
        "mitre_technique": alert.get("mitre_technique") or "Unmapped",
        "raw_hash_sha256": alert.get("raw_hash_sha256") or alert.get("sha256_hash"),
        "raw_record_json": alert.get("raw_record_json") or alert.get("raw_json"),
        "ingested_at": ingested_at,
        "updated_at": alert.get("updated_at") or now,
        "sla_due_at": due_at,
        "first_response_at": alert.get("first_response_at"),
        "timestamp": norm_timestamp,
        "current_severity": str(severity).title(),
        "sha256_hash": alert.get("raw_hash_sha256") or alert.get("sha256_hash"),
        "raw_json": alert.get("raw_record_json") or alert.get("raw_json"),
        "case_id": alert.get("case_id"),
    }
    return [record[column] for column in ALERT_COLUMNS]


def _insert_alert(con: sqlite3.Connection, alert: Mapping[str, Any], *, ignore_duplicates: bool = False) -> bool:
    placeholders = ",".join("?" for _ in ALERT_COLUMNS)
    verb = "INSERT OR IGNORE" if ignore_duplicates else "INSERT"
    cursor = con.execute(f"{verb} INTO alerts({','.join(ALERT_COLUMNS)}) VALUES ({placeholders})", _alert_values(alert))
    if cursor.rowcount == 1:
        case_id = alert.get("case_id")
        if case_id and con.execute("SELECT 1 FROM cases WHERE case_id = ?", (str(case_id),)).fetchone():
            con.execute("INSERT OR IGNORE INTO case_alerts(case_id, alert_id, linked_by, linked_at) VALUES(?,?,?,?)", (str(case_id), str(alert.get("alert_id")), "Import", utc_now()))
        return True
    return False


def _log_change(con: sqlite3.Connection, *, actor: str, action: str, entity_type: str, entity_id: str, old: Any, new: Any) -> None:
    _insert_audit(con, actor=actor, action=action, entity_type=entity_type, entity_id=entity_id, old_value=old, new_value=new)


def save_alert(alert: Mapping[str, Any], db_path: str | Path | None = None, *, actor: str = "SOC Analyst") -> None:
    init_db(db_path)
    values = _alert_values(alert)
    cols = ",".join(ALERT_COLUMNS)
    placeholders = ",".join("?" for _ in ALERT_COLUMNS)
    updates = ",".join(f"{col}=excluded.{col}" for col in ALERT_COLUMNS if col not in {"alert_id", "raw_hash_sha256", "raw_record_json", "raw_json", "sha256_hash"})
    with closing(get_connection(db_path)) as con:
        with con:
            previous = con.execute("SELECT * FROM alerts WHERE alert_id = ?", (str(alert.get("alert_id")),)).fetchone()
            con.execute(f"INSERT INTO alerts({cols}) VALUES({placeholders}) ON CONFLICT(alert_id) DO UPDATE SET {updates}", values)
            case_id = alert.get("case_id")
            if case_id and con.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone():
                con.execute("INSERT OR IGNORE INTO case_alerts(case_id,alert_id,linked_by,linked_at) VALUES(?,?,?,?)", (case_id, alert.get("alert_id"), actor, utc_now()))
            if previous:
                old_case_ids = [r["case_id"] for r in con.execute("SELECT case_id FROM case_alerts WHERE alert_id = ?", (alert.get("alert_id"),)).fetchall()]
                _recalculate_case_scores(con, old_case_ids)
            _log_change(con, actor=actor, action="UPSERT_ALERT", entity_type="Alert", entity_id=str(alert.get("alert_id")), old=dict(previous) if previous else None, new={"classification": alert.get("classification"), "severity": alert.get("current_severity") or alert.get("analyst_severity")})


def save_alerts(alerts: Iterable[Mapping[str, Any]], db_path: str | Path | None = None) -> int:
    init_db(db_path)
    inserted = 0
    with closing(get_connection(db_path)) as con:
        with con:
            for alert in alerts:
                inserted += int(_insert_alert(con, alert, ignore_duplicates=False))
            case_ids = [row["case_id"] for row in con.execute("SELECT DISTINCT case_id FROM case_alerts").fetchall()]
            _recalculate_case_scores(con, case_ids)
    return inserted


def _read_alert(con: sqlite3.Connection, alert_id: str) -> dict[str, Any] | None:
    row = con.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
    return _compat_alert(dict(row), _linked_case_id(con, alert_id)) if row else None


def get_alert(alert_id: str, db_path: str | Path | None = None) -> Optional[dict[str, Any]]:
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        return _read_alert(con, alert_id)


def get_alerts(db_path: str | Path | None = None, *, status: str | None = None, severity: str | None = None,
               classification: str | None = None, unassigned_only: bool = False, limit: int | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("a.status = ?"); params.append(status)
    if severity:
        clauses.append("a.analyst_severity = ?"); params.append(severity)
    if classification:
        clauses.append("a.classification = ?"); params.append(classification)
    if unassigned_only:
        clauses.append("NOT EXISTS (SELECT 1 FROM case_alerts ca WHERE ca.alert_id = a.alert_id)")
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    sql = "SELECT a.* FROM alerts a" + where + " ORDER BY CASE WHEN a.timestamp_valid=1 THEN 0 ELSE 1 END, a.timestamp_norm DESC, a.alert_id"
    if limit is not None:
        sql += " LIMIT ?"; params.append(max(0, int(limit)))
    with closing(get_connection(db_path)) as con:
        rows = con.execute(sql, params).fetchall()
        return [_compat_alert(dict(row), _linked_case_id(con, str(row["alert_id"]))) for row in rows]


def update_alert(alert_id: str, updates: Mapping[str, Any], db_path: str | Path | None = None, *, actor: str = "SOC Analyst") -> bool:
    if "case_id" in updates:
        new_case = updates["case_id"]
        return attach_alerts_to_case(str(new_case), [alert_id], db_path, actor=actor) > 0 if new_case else remove_alert_from_case(alert_id, db_path, actor=actor)
    invalid = set(updates) - ALERT_UPDATABLE_COLUMNS
    if invalid:
        raise ValueError(f"Unsupported alert fields: {', '.join(sorted(invalid))}")
    if not updates:
        return False
    mapped: dict[str, Any] = {}
    for key, value in updates.items():
        if key in {"current_severity", "analyst_severity"}:
            mapped["current_severity"] = str(value).title(); mapped["analyst_severity"] = str(value).title()
        else:
            mapped[key] = value
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        with con:
            row = con.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if not row:
                return False
            previous = dict(row)
            if not previous.get("first_response_at") and ("classification" in mapped or mapped.get("status") in {"In Progress", "Escalated", "Closed"}):
                mapped["first_response_at"] = utc_now()
            severity_change = mapped.get("analyst_severity") or mapped.get("current_severity")
            if severity_change and not previous.get("first_response_at"):
                ingested = _parse_utc(previous.get("ingested_at")) or datetime.now(timezone.utc)
                target = SLA_TARGET_MINUTES.get(str(severity_change).title(), SLA_TARGET_MINUTES["Medium"])
                mapped["sla_due_at"] = (ingested + timedelta(minutes=target)).strftime("%Y-%m-%dT%H:%M:%SZ")
            assignments = ",".join(f"{key} = ?" for key in mapped)
            con.execute(f"UPDATE alerts SET {assignments}, updated_at = ? WHERE alert_id = ?", [*mapped.values(), utc_now(), alert_id])
            current = dict(con.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone())
            linked_ids = [r["case_id"] for r in con.execute("SELECT case_id FROM case_alerts WHERE alert_id = ?", (alert_id,)).fetchall()]
            _recalculate_case_scores(con, linked_ids)
            _log_change(con, actor=actor, action="UPDATE_ALERT", entity_type="Alert", entity_id=alert_id,
                        old={k: previous.get(k) for k in mapped}, new={k: current.get(k) for k in mapped})
    return True


def create_case(case: Mapping[str, Any], alert_ids: Iterable[str] = (), db_path: str | Path | None = None, *, actor: str = "SOC Analyst") -> str:
    init_db(db_path)
    selected = list(dict.fromkeys(str(item) for item in alert_ids if str(item).strip()))
    values = {column: case.get(column) for column in CASE_COLUMNS}
    values["case_id"] = str(case.get("case_id") or "")
    values["title"] = str(case.get("title") or values["case_id"])
    values["status"] = case.get("status") or "Open"
    values["priority_score"] = case.get("priority_score", case.get("risk_score", 0)) or 0
    values["risk_score"] = case.get("risk_score", values["priority_score"]) or 0
    values["priority_tier"] = case.get("priority_tier") or "P4 - Low"
    values["risk_breakdown"] = case.get("risk_breakdown") or ""
    values["created_at"] = case.get("created_at") or utc_now()
    values["updated_at"] = case.get("updated_at") or values["created_at"]
    with closing(get_connection(db_path)) as con:
        with con:
            con.execute(f"INSERT INTO cases({','.join(CASE_COLUMNS)}) VALUES({','.join('?' for _ in CASE_COLUMNS)})", [values[c] for c in CASE_COLUMNS])
            for alert_id in selected:
                exists = con.execute("SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
                if exists:
                    con.execute("INSERT OR IGNORE INTO case_alerts(case_id,alert_id,linked_by,linked_at) VALUES(?,?,?,?)", (values["case_id"], alert_id, actor, utc_now()))
                    con.execute(
                        "UPDATE alerts SET status=CASE WHEN status='New' THEN 'In Progress' ELSE status END, "
                        "first_response_at=COALESCE(first_response_at, ?) WHERE alert_id=?",
                        (utc_now(), alert_id),
                    )
            _recalculate_case_scores(con, [values["case_id"]])
            _log_change(con, actor=actor, action="CREATE_CASE", entity_type="Case", entity_id=values["case_id"], old=None, new={"title": values["title"], "linked_alert_ids": selected})
    return values["case_id"]


def delete_alert(alert_id: str, db_path: str | Path | None = None, *, actor: str = "SOC Analyst") -> bool:
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        with con:
            case_ids = [r["case_id"] for r in con.execute("SELECT case_id FROM case_alerts WHERE alert_id = ?", (alert_id,)).fetchall()]
            row = con.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if not row:
                return False
            old = dict(row)
            con.execute("DELETE FROM alerts WHERE alert_id = ?", (alert_id,))
            _recalculate_case_scores(con, case_ids)
            _log_change(con, actor=actor, action="DELETE_ALERT", entity_type="Alert", entity_id=alert_id, old=old, new=None)
    return True


def attach_alerts_to_case(case_id: str, alert_ids: Iterable[str], db_path: str | Path | None = None, *, actor: str = "SOC Analyst") -> int:
    init_db(db_path)
    selected = list(dict.fromkeys(str(item) for item in alert_ids))
    changed = 0
    with closing(get_connection(db_path)) as con:
        with con:
            if not con.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone():
                raise ValueError(f"Case not found: {case_id}")
            for alert_id in selected:
                if not con.execute("SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone():
                    continue
                cursor = con.execute("INSERT OR IGNORE INTO case_alerts(case_id,alert_id,linked_by,linked_at) VALUES(?,?,?,?)", (case_id, alert_id, actor, utc_now()))
                changed += cursor.rowcount
                con.execute(
                    "UPDATE alerts SET status=CASE WHEN status='New' THEN 'In Progress' ELSE status END, "
                    "first_response_at=COALESCE(first_response_at, ?) WHERE alert_id=?",
                    (utc_now(), alert_id),
                )
            _recalculate_case_scores(con, [case_id])
            if changed:
                _log_change(con, actor=actor, action="LINK_ALERTS_TO_CASE", entity_type="Case", entity_id=case_id, old=None, new={"alert_ids": selected})
    return changed


def remove_alert_from_case(alert_id: str, db_path: str | Path | None = None, *, case_id: str | None = None, actor: str = "SOC Analyst") -> bool:
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        with con:
            if case_id is None:
                rows = con.execute("SELECT case_id FROM case_alerts WHERE alert_id = ?", (alert_id,)).fetchall()
            else:
                rows = con.execute("SELECT case_id FROM case_alerts WHERE alert_id = ? AND case_id = ?", (alert_id, case_id)).fetchall()
            case_ids = [str(r["case_id"]) for r in rows]
            if not case_ids:
                # Legacy fallback.
                con.execute("UPDATE alerts SET case_id = NULL WHERE alert_id = ?", (alert_id,))
                return False
            for item in case_ids:
                con.execute("DELETE FROM case_alerts WHERE alert_id = ? AND case_id = ?", (alert_id, item))
            remaining = _linked_case_id(con, alert_id)
            con.execute("UPDATE alerts SET case_id = ? WHERE alert_id = ?", (remaining, alert_id))
            _recalculate_case_scores(con, case_ids)
            _log_change(con, actor=actor, action="UNLINK_ALERT_FROM_CASE", entity_type="Alert", entity_id=alert_id, old={"case_ids": case_ids}, new={"case_ids": remaining})
    return True


def get_case(case_id: str, db_path: str | Path | None = None) -> Optional[dict[str, Any]]:
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        row = con.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    if not row:
        return None
    result = dict(row)
    result["risk_score"] = result.get("priority_score", result.get("risk_score", 0))
    result["priority_score"] = result.get("priority_score", result.get("risk_score", 0))
    result["priority_tier"] = result.get("priority_tier") or "P4 - Low"
    return result


def get_cases(db_path: str | Path | None = None, *, status: str | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    sql = "SELECT * FROM cases"; params: tuple[Any, ...] = ()
    if status:
        sql += " WHERE status = ?"; params = (status,)
    sql += " ORDER BY updated_at DESC, case_id"
    with closing(get_connection(db_path)) as con:
        rows = [dict(row) for row in con.execute(sql, params).fetchall()]
    for row in rows:
        row["risk_score"] = row.get("priority_score", row.get("risk_score", 0))
    return rows


def get_case_alerts(case_id: str, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        rows = con.execute("SELECT a.* FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.alert_id WHERE ca.case_id = ? ORDER BY CASE WHEN a.timestamp_valid=1 THEN 0 ELSE 1 END, a.timestamp_norm, a.alert_id", (case_id,)).fetchall()
        return [_compat_alert(dict(row), case_id) for row in rows]


def update_case(case_id: str, updates: Mapping[str, Any], db_path: str | Path | None = None, *, actor: str = "SOC Analyst") -> bool:
    invalid = set(updates) - CASE_UPDATABLE_COLUMNS
    if invalid:
        raise ValueError(f"Unsupported case fields: {', '.join(sorted(invalid))}")
    if not updates:
        return False
    mapped = dict(updates)
    if "risk_score" in mapped and "priority_score" not in mapped:
        mapped["priority_score"] = mapped["risk_score"]
    if "priority_score" in mapped:
        mapped["risk_score"] = mapped["priority_score"]
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        with con:
            oldrow = con.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            if not oldrow:
                return False
            old = dict(oldrow)
            assigns = ",".join(f"{key} = ?" for key in mapped)
            con.execute(f"UPDATE cases SET {assigns} WHERE case_id = ?", [*mapped.values(), case_id])
            _log_change(con, actor=actor, action="UPDATE_CASE", entity_type="Case", entity_id=case_id,
                        old={key: old.get(key) for key in mapped}, new=mapped)
    return True


def add_note(target_type: str, target_id: str, analyst_name: str, note_text: str, created_at: str,
             db_path: str | Path | None = None, *, note_type: str = "Triage_Finding") -> int:
    init_db(db_path)
    target = str(target_type).lower()
    alert_id = str(target_id) if target == "alert" else None
    case_id = str(target_id) if target == "case" else None
    with closing(get_connection(db_path)) as con:
        with con:
            cursor = con.execute(
                "INSERT INTO notes(alert_id,case_id,author,note_type,note_text,created_at,target_type,target_id,analyst_name) VALUES(?,?,?,?,?,?,?,?,?)",
                (alert_id, case_id, analyst_name, note_type, note_text, created_at, target, target_id, analyst_name),
            )
            _log_change(con, actor=analyst_name, action="ADD_NOTE", entity_type="Case" if case_id else "Alert", entity_id=target_id, old=None, new={"note_type": note_type, "note_text": note_text})
            return int(cursor.lastrowid)


def get_notes(target_type: str, target_id: str, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    target = str(target_type).lower()
    with closing(get_connection(db_path)) as con:
        if target == "case":
            rows = con.execute("SELECT * FROM notes WHERE case_id = ? OR (target_type = 'case' AND target_id = ?) ORDER BY created_at DESC,note_id DESC", (target_id, target_id)).fetchall()
        else:
            rows = con.execute("SELECT * FROM notes WHERE alert_id = ? OR (target_type = 'alert' AND target_id = ?) ORDER BY created_at DESC,note_id DESC", (target_id, target_id)).fetchall()
    results = []
    for row in rows:
        item = dict(row); item["analyst_name"] = item.get("author") or item.get("analyst_name") or "SOC Analyst"
        results.append(item)
    return results


def get_case_all_notes(case_id: str, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return notes linked directly to the case or to any of its linked alerts."""
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        rows = con.execute(
            "SELECT DISTINCT n.* FROM notes n LEFT JOIN case_alerts ca ON ca.alert_id = n.alert_id "
            "WHERE n.case_id = ? OR ca.case_id = ? ORDER BY n.created_at,n.note_id", (case_id, case_id)
        ).fetchall()
    return [dict(row) for row in rows]


def log_action(actor: str, action: str, target_id: str, details: str | Mapping[str, Any], timestamp: str,
               db_path: str | Path | None = None, *, entity_type: str | None = None,
               old_value: Any = None, new_value: Any = None) -> int:
    init_db(db_path)
    if isinstance(details, Mapping):
        if old_value is None: old_value = details.get("old_value", details.get("old"))
        if new_value is None: new_value = details.get("new_value", details.get("new"))
    else:
        details = str(details)
    target_action = action.upper()
    inferred = entity_type or ("Case" if "CASE" in target_action else "Alert" if any(word in target_action for word in ("ALERT", "TRIAGE", "CLASSIF", "SEVERITY")) else "System")
    with closing(get_connection(db_path)) as con:
        with con:
            return _insert_audit(con, actor=actor, action=action, entity_type=inferred, entity_id=target_id,
                                 old_value=old_value, new_value=new_value, details=details, timestamp=timestamp)


def get_audit_logs(db_path: str | Path | None = None, *, limit: int = 200) -> list[dict[str, Any]]:
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        rows = con.execute("SELECT * FROM audit_log ORDER BY timestamp DESC,log_id DESC LIMIT ?", (max(0, int(limit)),)).fetchall()
    results = []
    for row in rows:
        item = dict(row); item["actor"] = item.get("analyst_name") or item.get("actor"); item["target_id"] = item.get("entity_id") or item.get("target_id")
        if not item.get("details"):
            item["details"] = json.dumps({"old_value": item.get("old_value"), "new_value": item.get("new_value")}, ensure_ascii=False)
        results.append(item)
    return results


def reset_operational_data(db_path: str | Path | None = None, *, actor: str = "SOC Analyst") -> dict[str, int]:
    """Clear local alerts, cases and notes while preserving the audit history.

    The reset itself is appended to the hash-chained audit trail, so a clean
    demo reset remains accountable. No database file is deleted.
    """
    init_db(db_path)
    with closing(get_connection(db_path)) as con:
        with con:
            alert_count = int(con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            case_count = int(con.execute("SELECT COUNT(*) FROM cases").fetchone()[0])
            note_count = int(con.execute("SELECT COUNT(*) FROM notes").fetchone()[0])
            con.execute("DELETE FROM cases")
            con.execute("DELETE FROM alerts")
            # Notes with neither FK are legacy or malformed orphans; remove
            # them as part of operational-data reset while retaining audit rows.
            con.execute("DELETE FROM notes WHERE alert_id IS NULL AND case_id IS NULL")
            details = {"deleted_alerts": alert_count, "deleted_cases": case_count, "deleted_notes": note_count,
                       "audit_history_preserved": True}
            _insert_audit(
                con, actor=actor, action="RESET_OPERATIONAL_DATA", entity_type="System",
                entity_id="LOCAL_DATABASE", old_value=details,
                new_value={"alerts": 0, "cases": 0, "notes": 0, "audit_log": "preserved"}, details=details,
            )
    return {"deleted_alerts": alert_count, "deleted_cases": case_count, "deleted_notes": note_count}


def calculate_sla_metrics(alert: Mapping[str, Any], now: datetime | None = None) -> dict[str, Any]:
    severity = str(alert.get("analyst_severity") or alert.get("current_severity") or alert.get("severity_hint") or "Medium").title()
    target_minutes = SLA_TARGET_MINUTES.get(severity, SLA_TARGET_MINUTES["Medium"])
    ingested = _parse_utc(alert.get("ingested_at")) or (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    due = _parse_utc(alert.get("sla_due_at")) or ingested + timedelta(minutes=target_minutes)
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    response = _parse_utc(alert.get("first_response_at"))
    if response:
        status = "Met" if response <= due else "Breached"
        remaining = 0
    elif current > due:
        status = "Breached"; remaining = 0
    else:
        status = "At Risk" if (due - current).total_seconds() <= min(15 * 60, target_minutes * 0.25 * 60) else "On Track"
        remaining = max(0, int((due - current).total_seconds() // 60))
    return {"severity": severity, "target_minutes": target_minutes, "due_at": due.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "first_response_at": response.strftime("%Y-%m-%dT%H:%M:%SZ") if response else None,
            "status": status, "remaining_minutes": remaining, "breached": status == "Breached"}


def get_sla_summary(alerts: Iterable[Mapping[str, Any]], now: datetime | None = None) -> dict[str, int]:
    summary = {"On Track": 0, "At Risk": 0, "Breached": 0, "Met": 0}
    for alert in alerts:
        summary[calculate_sla_metrics(alert, now=now)["status"]] += 1
    return summary


def get_alerts_with_sla(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    rows = get_alerts(db_path)
    for row in rows:
        row["sla"] = calculate_sla_metrics(row)
        row["sla_status"] = row["sla"]["status"]
        row["sla_due_at"] = row["sla"]["due_at"]
    return rows


def persist_ingestion(alerts: Iterable[Mapping[str, Any]], *, file_name: str, malformed_timestamp_count: int,
                      actor: str = "SOC Analyst", error: str | None = None, db_path: str | Path | None = None) -> dict[str, int]:
    init_db(db_path)
    records = list(alerts); imported = 0; skipped = 0
    with closing(get_connection(db_path)) as con:
        with con:
            affected_case_ids: set[str] = set()
            for item in records:
                if _insert_alert(con, item, ignore_duplicates=True):
                    imported += 1
                    if item.get("case_id"):
                        affected_case_ids.add(str(item.get("case_id")))
                else:
                    skipped += 1
            _recalculate_case_scores(con, affected_case_ids)
            details = {"file_name": file_name, "imported_count": imported, "skipped_count": skipped,
                       "malformed_timestamp_count": int(malformed_timestamp_count)}
            if error: details["error"] = error
            audit_id = _insert_audit(con, actor=actor, action="INGEST_ALERTS_FAILED" if error else "INGEST_ALERTS",
                                     entity_type="Import", entity_id=file_name, old_value=None, new_value=details, details=details)
    return {"imported_count": imported, "skipped_count": skipped, "audit_log_id": audit_id}


if __name__ == "__main__":
    print(f"Initialized local SOC database: {init_db()}")
