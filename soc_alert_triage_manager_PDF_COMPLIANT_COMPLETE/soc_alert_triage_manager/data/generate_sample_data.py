"""Generate a deterministic 36-record synthetic SOC dataset (CSV and JSON).

Only RFC 5737 documentation ranges and RFC 1918 private ranges are used.
All identities, hosts, events, and descriptions are fictional.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIELDS = ["alert_id", "timestamp", "source", "username", "host", "source_ip", "event_type", "description", "severity_hint"]


def sample_records() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = [
        # Required five-stage coordinated attack chain: FIN-LAPTOP-12 / a.hassan / 36 minutes.
        ("2026-12-07T08:00:00Z", "Email_Gateway", "a.hassan", "FIN-LAPTOP-12", "198.51.100.41", "phishing_attachment", "Synthetic stage 1/5: an unexpected invoice attachment was delivered to a.hassan on FIN-LAPTOP-12.", "High"),
        ("2026-12-07T08:06:00Z", "EDR", "a.hassan", "FIN-LAPTOP-12", "198.51.100.41", "suspicious_powershell", "Synthetic stage 2/5: a child process launched an encoded PowerShell command shortly after the attachment event.", "High"),
        ("2026-12-07T08:13:00Z", "Windows_Security", "a.hassan", "FIN-LAPTOP-12", "198.51.100.41", "privilege_escalation", "Synthetic stage 3/5: the user context was observed receiving an unexpected elevated token.", "Critical"),
        ("2026-12-07T08:24:00Z", "Windows_Security", "a.hassan", "FIN-LAPTOP-12", "198.51.100.41", "lateral_movement_smb", "Synthetic stage 4/5: the account initiated an SMB administrative-share session to CORE-FS-02 without an associated change ticket.", "High"),
        ("2026-12-07T08:36:00Z", "DNS_Sensor", "a.hassan", "FIN-LAPTOP-12", "198.51.100.41", "unusual_outbound_dns", "Synthetic stage 5/5: repeated high-entropy DNS TXT queries followed the SMB activity.", "Critical"),
        # Additional suspicious, unrelated alerts.
        ("2026-12-07T08:43:00Z", "Linux_Auth", "svc_batch", "LINUX-APP-02", "203.0.113.77", "brute_force_rdp", "Repeated SSH failures targeted a service account from a documentation-range address.", "High"),
        ("2026-12-07T08:49:00Z", "VPN_Gateway", "m.samir", "VPN-GW-01", "203.0.113.88", "failed_vpn_login", "Repeated VPN authentication failures were recorded for a remote-access account.", "Medium"),
        ("2026-12-07T09:02:00Z", "EDR", "r.saleh", "HR-WS-14", "10.20.14.23", "suspicious_powershell", "An unsigned script invoked PowerShell from a user-writable directory; owner confirmation is pending.", "Medium"),
        ("2026-12-07T09:18:00Z", "Network_IDS", "unknown", "ENG-SRV-04", "10.20.44.90", "port_scan_internal", "A workstation probed multiple internal server ports outside the authorized scan window.", "Medium"),
        ("2026-12-07T09:27:00Z", "Linux_Auth", "root", "LINUX-DB-03", "198.51.100.91", "brute_force_rdp", "A high rate of failed root SSH authentication attempts was recorded.", "Critical"),
        ("2026-12-07T09:34:00Z", "Email_Gateway", "s.mostafa", "MKT-WS-12", "192.0.2.44", "phishing_attachment", "An unexpected archive attachment was delivered and flagged by local training policy.", "High"),
        ("2026-12-07T09:42:00Z", "DNS_Sensor", "svc_web", "WEB-SRV-02", "10.20.2.22", "unusual_outbound_dns", "A web host generated TXT lookups to a newly observed domain above baseline.", "Medium"),
        ("2026-12-07T09:55:00Z", "Windows_Security", "p.kamal", "OPS-WS-03", "10.20.3.19", "privilege_escalation", "A standard account was added to a local administrators group without a change record.", "High"),
        ("2026-12-07T10:03:00Z", "VPN_Gateway", "d.youssef", "VPN-GW-01", "203.0.113.105", "failed_vpn_login", "Repeated failures targeted a remote-access account; no successful session is shown.", "High"),
        ("2026-12-07T10:14:00Z", "EDR", "f.ahmed", "FIN-WS-19", "10.20.19.28", "suspicious_powershell", "PowerShell spawned an unexpected network utility from a temporary folder.", "High"),
        ("2026-12-07T10:28:00Z", "Network_IDS", "unknown", "LAB-WS-06", "10.20.6.66", "port_scan_internal", "An internal endpoint contacted multiple administrative ports; source owner confirmation is pending.", "Medium"),
        ("2026-12-07T10:39:00Z", "DNS_Sensor", "svc_app", "APP-SRV-07", "10.20.7.27", "unusual_outbound_dns", "Repeated TXT lookups to a newly observed domain were detected from an application host.", "High"),
        ("2026-12-07T10:51:00Z", "EDR", "h.mohamed", "FIN-WS-22", "10.20.22.33", "suspicious_powershell", "A hidden PowerShell window attempted to modify a protected registry location.", "High"),
        ("2026-12-07T11:06:00Z", "Windows_Security", "it.support", "CORE-DC-01", "10.20.0.15", "brute_force_rdp", "A privileged support account had repeated RDP authentication failures.", "Critical"),
        ("2026-12-07T11:17:00Z", "Windows_Security", "svc_deploy", "APP-SRV-05", "10.20.5.17", "lateral_movement_smb", "An SMB administrative-share session was observed outside the normal deployment window.", "High"),
        # Six clear false positives / authorized administrative activity.
        ("2026-12-07T11:30:00Z", "Backup_Scheduler", "svc_backup", "FILE-SRV-02", "10.20.2.15", "scheduled_backup", "FALSE POSITIVE: scheduled IT backup job BKP-204 ran within the approved backup window.", "Low"),
        ("2026-12-07T11:35:00Z", "Vulnerability_Scanner", "scanner_svc", "SCAN-VM-01", "10.20.5.50", "port_scan_internal", "FALSE POSITIVE: approved vulnerability scanner performed its documented weekly subnet scan.", "Low"),
        ("2026-12-07T11:40:00Z", "Endpoint_Management", "svc_sccm", "FIN-WS-08", "10.20.8.31", "benign_admin_script", "FALSE POSITIVE: signed SCCM maintenance script ran during the approved patch window.", "Low"),
        ("2026-12-07T11:45:00Z", "Windows_Security", "svc_deploy", "APP-SRV-05", "10.20.5.17", "benign_admin_script", "FALSE POSITIVE: internal deployment agent ran its signed release script during an approved change.", "Low"),
        ("2026-12-07T11:50:00Z", "Linux_Audit", "svc_logrotate", "LINUX-WEB-01", "10.20.1.10", "benign_admin_script", "FALSE POSITIVE: scheduled log rotation ran under its dedicated service account.", "Low"),
        ("2026-12-07T11:55:00Z", "IT_Automation", "svc_patch", "CORE-DC-02", "10.20.0.16", "scheduled_backup", "FALSE POSITIVE: authorized configuration backup completed under a documented change ticket.", "Low"),
        # Edge cases: two malformed timestamps and blank optional fields.
        ("", "Backup_Scheduler", "svc_backup", "FILE-SRV-03", "10.20.2.16", "scheduled_backup", "Edge case: original timestamp is missing; source record remains available for review.", "Low"),
        ("yesterday after lunch", "Vulnerability_Scanner", "scanner_svc", "SCAN-VM-02", "10.20.5.51", "port_scan_internal", "Edge case: timestamp is malformed; scanner scope still requires verification.", "Medium"),
        ("2026-12-07T12:04:00Z", "VPN_Gateway", "", "VPN-GW-02", "", "failed_vpn_login", "Edge case: username and source IP are blank in the original feed.", "Low"),
        ("2026-12-07T12:11:00Z", "EDR", "n.ali", "", "10.20.8.44", "suspicious_powershell", "Edge case: optional host is blank; endpoint identity requires enrichment.", "Medium"),
        ("2026-12-07T12:19:00Z", "Network_IDS", "netops_scan", "SCAN-VM-03", "10.20.5.52", "port_scan_internal", "Network discovery activity matched the approved monthly scanner inventory.", "Low"),
        ("2026-12-07T12:26:00Z", "Windows_Security", "j.amin", "HR-WS-18", "10.20.18.24", "privilege_escalation", "A user received a privileged group membership change without a recorded ticket.", "High"),
        ("2026-12-07T12:34:00Z", "Email_Gateway", "l.saad", "FIN-WS-31", "192.0.2.89", "phishing_attachment", "A macro-enabled document was blocked before execution by the mail gateway.", "High"),
        ("2026-12-07T12:42:00Z", "EDR", "svc_backup", "FILE-SRV-02", "10.20.2.15", "benign_admin_script", "A signed backup validation script ran after the scheduled job completed.", "Low"),
        ("2026-12-07T12:50:00Z", "Windows_Security", "a.hassan", "FIN-LAPTOP-12", "198.51.100.41", "failed_vpn_login", "A subsequent VPN authentication failure for a.hassan is included for cross-source context.", "Medium"),
        ("2026-12-07T13:02:00Z", "Firewall", "svc_app", "APP-SRV-09", "10.20.9.29", "unusual_outbound_dns", "Outbound DNS activity from an application server differs from its training baseline.", "Medium"),
    ]
    result: list[dict[str, Any]] = []
    for index, row in enumerate(rows, start=1):
        timestamp, source, user, host, ip, event_type, description, severity = row
        result.append({
            "alert_id": f"ALT-{1000 + index}", "timestamp": timestamp, "source": source,
            "username": user, "host": host, "source_ip": ip, "event_type": event_type,
            "description": description, "severity_hint": severity,
        })
    return result


def generate_sample_data(output_dir: str | Path | None = None) -> tuple[Path, Path]:
    target = Path(output_dir) if output_dir else PROJECT_ROOT / "data"
    target.mkdir(parents=True, exist_ok=True)
    records = sample_records()
    csv_path = target / "synthetic_alerts.csv"
    json_path = target / "synthetic_alerts.json"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader(); writer.writerows(records)
    json_path.write_text(json.dumps(records, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    # Preserve historical UI/button names while the PDF names remain primary.
    (target / "sample_alerts.csv").write_text(csv_path.read_text(encoding="utf-8"), encoding="utf-8")
    (target / "sample_alerts.json").write_text(json_path.read_text(encoding="utf-8"), encoding="utf-8")
    return csv_path, json_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the offline synthetic SOC dataset.")
    parser.add_argument("--output-dir", default=str(PROJECT_ROOT / "data"))
    args = parser.parse_args()
    csv_path, json_path = generate_sample_data(args.output_dir)
    print(f"Generated {csv_path}"); print(f"Generated {json_path}")


if __name__ == "__main__":
    main()
