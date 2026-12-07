"""Validated offline CSV/JSON alert ingestion with evidence preservation.

The UEL/EUE brief treats alert_id, timestamp, source, event_type, description,
and severity_hint as mandatory. username, host, and source_ip are optional;
blank optional values are normalized to analyst-friendly values and reported.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from core.database import persist_ingestion

REQUIRED_COLUMNS = ("alert_id", "timestamp", "source", "event_type", "description", "severity_hint")
OPTIONAL_COLUMNS = ("username", "host", "source_ip")
SEVERITY_MAP = {
    "critical": "Critical", "crit": "Critical", "high": "High",
    "medium": "Medium", "moderate": "Medium", "med": "Medium",
    "low": "Low", "info": "Low", "informational": "Low",
}
PROJECT_ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK_PATH = PROJECT_ROOT / "knowledge_base" / "mitre_playbooks.json"
if not PLAYBOOK_PATH.exists():
    PLAYBOOK_PATH = PROJECT_ROOT / "data" / "mitre_playbooks.json"


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def load_playbooks(path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    source = Path(path) if path else PLAYBOOK_PATH
    try:
        value = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return {str(key).strip().casefold(): item for key, item in value.items() if isinstance(item, dict)} if isinstance(value, dict) else {}


def parse_timestamp(value: Any) -> tuple[str, int]:
    """Normalize valid ISO-8601 input to UTC ``YYYY-MM-DDTHH:MM:SSZ``."""
    raw = _text(value)
    if not raw:
        return "MISSING_TIMESTAMP", 0
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), 1
    except (TypeError, ValueError, OverflowError):
        return raw, 0


def _raw_json(record: Mapping[str, Any]) -> str:
    # Preserve the exact values/keys of the parsed source row; formatting is
    # deterministic so the hash can be independently reproduced.
    return json.dumps(dict(record), ensure_ascii=False, separators=(",", ":"), default=str)


def _validate_ip(value: str) -> tuple[str, bool]:
    if not value:
        return "N/A", True
    try:
        return str(ipaddress.ip_address(value)), True
    except ValueError:
        return value, False


def normalize_alert(record: Mapping[str, Any], playbooks: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    raw = dict(record)
    raw_json = _raw_json(raw)
    raw_hash = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
    timestamp_raw = _text(raw.get("timestamp"))
    timestamp_norm, timestamp_valid = parse_timestamp(timestamp_raw)
    severity_key = _text(raw.get("severity_hint")).casefold()
    severity = SEVERITY_MAP.get(severity_key, "Medium")
    event_type = _text(raw.get("event_type")).casefold().replace(" ", "_")
    mappings = playbooks if playbooks is not None else load_playbooks()
    playbook = mappings.get(event_type, {}) if isinstance(mappings, Mapping) else {}
    username = _text(raw.get("username")) or "Unknown"
    host = (_text(raw.get("host")) or "UNKNOWN").upper()
    source_ip, ip_valid = _validate_ip(_text(raw.get("source_ip")))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "alert_id": _text(raw.get("alert_id")),
        "timestamp_raw": timestamp_raw or "MISSING_TIMESTAMP",
        "timestamp_norm": timestamp_norm,
        "timestamp": timestamp_norm,  # legacy API alias
        "timestamp_valid": timestamp_valid,
        "source": _text(raw.get("source")),
        "username": username,
        "host": host,
        "source_ip": source_ip,
        "source_ip_valid": int(ip_valid),
        "event_type": event_type,
        "description": _text(raw.get("description")),
        "severity_hint": severity,
        "analyst_severity": severity,
        "current_severity": severity,  # legacy API alias
        "classification": _text(raw.get("classification")) or "Unclassified",
        "status": _text(raw.get("status")) or "New",
        "mitre_tactic": _text(playbook.get("mitre_tactic")) or "Unmapped",
        "mitre_technique": _text(playbook.get("mitre_technique")) or "Unmapped",
        "raw_hash_sha256": raw_hash,
        "sha256_hash": raw_hash,  # legacy API alias
        "raw_record_json": raw_json,
        "raw_json": raw_json,  # legacy API alias
        "ingested_at": now,
        "updated_at": now,
        "case_id": _text(raw.get("case_id")) or None,
        "_optional_blank": [field for field in OPTIONAL_COLUMNS if not _text(raw.get(field))],
        "_source_ip_valid": ip_valid,
    }


def parse_csv_text(text: str) -> list[dict[str, Any]]:
    if not text or not text.strip():
        raise ValueError("The CSV file is empty.")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("The CSV file is empty or does not contain a header row.")
    reader.fieldnames = [str(name).strip() if name is not None else "" for name in reader.fieldnames]
    if len(reader.fieldnames) != len(set(reader.fieldnames)):
        raise ValueError("The CSV file contains duplicate column names. Please provide one column per field.")
    records = [dict(row) for row in reader]
    if not records:
        raise ValueError("The CSV file contains a header but no alert records.")
    return records


def parse_json_text(text: str) -> list[dict[str, Any]]:
    if not text or not text.strip():
        raise ValueError("The JSON file is empty.")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"The JSON file is malformed (line {exc.lineno}, column {exc.colno}): {exc.msg}.") from exc
    if isinstance(payload, dict):
        payload = payload.get("alerts", [payload])
    if not isinstance(payload, list) or not payload:
        raise ValueError("JSON must contain a non-empty list of alert objects or an object with an 'alerts' list.")
    if any(not isinstance(row, dict) for row in payload):
        raise ValueError("Every JSON alert record must be an object with named fields.")
    return payload


def _validate_records(records: list[Mapping[str, Any]]) -> None:
    if not records:
        raise ValueError("The file contains no alert records.")
    available = set().union(*(set(record.keys()) for record in records))
    missing = [field for field in REQUIRED_COLUMNS if field not in available]
    if missing:
        raise ValueError("Missing required columns: " + ", ".join(missing) + ".")
    # A row-level omission of a mandatory field is also a schema validation
    # failure. Blank values are retained as row-level data-quality warnings.
    missing_per_row: list[str] = []
    for index, row in enumerate(records, start=1):
        absent = [field for field in REQUIRED_COLUMNS if field not in row]
        if absent:
            missing_per_row.append(f"row {index}: {', '.join(absent)}")
    if missing_per_row:
        raise ValueError("Required fields are missing from records: " + "; ".join(missing_per_row) + ".")


def _failure_summary(file_name: str, file_type: str, error: str, db_path: str | Path | None, actor: str) -> dict[str, Any]:
    audit_id = None
    try:
        audit = persist_ingestion([], file_name=file_name, malformed_timestamp_count=0, actor=actor, error=error, db_path=db_path)
        audit_id = audit.get("audit_log_id")
    except Exception:
        pass
    return {
        "success": False, "file_name": file_name, "file_type": file_type,
        "total_records": 0, "valid_rows": 0, "imported_count": 0, "skipped_count": 0,
        "duplicate_count": 0, "rejected_count": 0, "malformed_timestamp_count": 0,
        "invalid_timestamps": 0, "valid_timestamps": 0, "blank_optional_field_count": 0,
        "invalid_ip_count": 0, "data_quality_warnings": [], "warnings": [], "error": error,
        "audit_log_id": audit_id,
    }


def ingest_records(records: Iterable[Mapping[str, Any]], db_path: str | Path | None = None,
                   *, file_name: str = "<records>", actor: str = "SOC Analyst") -> dict[str, Any]:
    try:
        source_records = list(records)
        if any(not isinstance(row, Mapping) for row in source_records):
            raise ValueError("Every alert record must be an object with named fields.")
        _validate_records(source_records)
    except (TypeError, ValueError) as exc:
        return _failure_summary(file_name, "records", str(exc), db_path, actor)

    playbooks = load_playbooks()
    normalized: list[dict[str, Any]] = []
    warnings: list[str] = []
    malformed = blank_optional_count = invalid_ip_count = rejected = 0
    for index, source_row in enumerate(source_records, start=1):
        item = normalize_alert(source_row, playbooks)
        label = item["alert_id"] or f"record {index}"
        if item["timestamp_valid"] == 0:
            malformed += 1
            warnings.append(f"{label}: timestamp '{item['timestamp_raw']}' is missing or invalid; original source value retained.")
        if item["_optional_blank"]:
            blank_optional_count += len(item["_optional_blank"])
            warnings.append(f"{label}: blank optional field(s) {', '.join(item['_optional_blank'])}; normalized to safe defaults.")
        if not item["_source_ip_valid"]:
            invalid_ip_count += 1
            warnings.append(f"{label}: source_ip '{item['source_ip']}' is not a valid IPv4/IPv6 address.")
        if not item["alert_id"]:
            rejected += 1
            warnings.append(f"Record {index}: missing alert_id; record rejected.")
            continue
        # Internal diagnostics are not persisted.
        item.pop("_optional_blank", None); item.pop("_source_ip_valid", None)
        normalized.append(item)

    try:
        audit = persist_ingestion(normalized, file_name=file_name, malformed_timestamp_count=malformed, actor=actor, db_path=db_path)
    except Exception as exc:
        return _failure_summary(file_name, "records", f"SQLite could not save the validated records: {exc}", db_path, actor)
    imported, skipped = audit["imported_count"], audit["skipped_count"]
    if skipped:
        warnings.append(f"{skipped} duplicate alert_id record(s) were skipped; existing analyst work was preserved.")
    if rejected:
        warnings.append(f"{rejected} record(s) were rejected because alert_id was blank.")
    return {
        "success": True, "file_name": file_name,
        "file_type": Path(file_name).suffix.lower().lstrip(".") or "records",
        "total_records": len(source_records), "valid_rows": len(normalized), "imported_count": imported,
        "skipped_count": skipped, "duplicate_count": skipped, "rejected_count": rejected,
        "malformed_timestamp_count": malformed,
        "invalid_timestamps": malformed, "valid_timestamps": sum(int(row["timestamp_valid"]) for row in normalized),
        "blank_optional_field_count": blank_optional_count, "invalid_ip_count": invalid_ip_count,
        "data_quality_warnings": warnings, "warnings": warnings, "error": None,
        "audit_log_id": audit["audit_log_id"],
    }


def _ingest_text(text: str, file_name: str, db_path: str | Path | None, actor: str) -> dict[str, Any]:
    suffix = Path(file_name).suffix.lower()
    try:
        if suffix == ".csv": records = parse_csv_text(text)
        elif suffix == ".json": records = parse_json_text(text)
        else: raise ValueError("Unsupported file type. Please upload a .csv or .json file.")
    except ValueError as exc:
        return _failure_summary(file_name, suffix.lstrip(".") or "unknown", str(exc), db_path, actor)
    result = ingest_records(records, db_path, file_name=file_name, actor=actor)
    result["file_type"] = suffix.lstrip(".")
    return result


def ingest_file(file_path: str | Path, db_path: str | Path | None = None, *, actor: str = "SOC Analyst") -> dict[str, Any]:
    source = Path(file_path)
    try:
        text = source.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return _failure_summary(source.name, source.suffix.lstrip("."), f"Could not read the file: {exc}", db_path, actor)
    except UnicodeError:
        return _failure_summary(source.name, source.suffix.lstrip("."), "The file is not valid UTF-8 text.", db_path, actor)
    return _ingest_text(text, source.name, db_path, actor)


def ingest_uploaded_bytes(file_name: str, content: bytes, db_path: str | Path | None = None,
                         *, actor: str = "SOC Analyst") -> dict[str, Any]:
    try:
        text = content.decode("utf-8-sig")
    except (AttributeError, UnicodeDecodeError):
        return _failure_summary(file_name, Path(file_name).suffix.lstrip("."), "The uploaded file is not valid UTF-8 text.", db_path, actor)
    return _ingest_text(text, Path(file_name).name, db_path, actor)


def ingest_uploaded_file(uploaded_file: Any, db_path: str | Path | None = None, *, actor: str = "SOC Analyst") -> dict[str, Any]:
    try:
        content = uploaded_file.getvalue()
        file_name = getattr(uploaded_file, "name", "uploaded_alerts.csv")
    except Exception as exc:
        return _failure_summary("uploaded_file", "unknown", f"Could not read uploaded file: {exc}", db_path, actor)
    return ingest_uploaded_bytes(file_name, content, db_path, actor=actor)
