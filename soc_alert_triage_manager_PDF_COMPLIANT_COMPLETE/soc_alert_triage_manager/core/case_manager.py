"""Case lifecycle, timeline, and report-export facade for the PDF architecture."""
from core.database import create_case, update_case, attach_alerts_to_case, remove_alert_from_case, add_note, get_case, get_case_alerts
from core.reporting import (
    build_case_timeline,
    export_technical_dossier_md,
    export_technical_dossier_html,
    export_technical_dossier_json,
    export_executive_brief_html,
)

__all__ = [
    "create_case", "update_case", "attach_alerts_to_case", "remove_alert_from_case", "add_note",
    "get_case", "get_case_alerts", "build_case_timeline", "export_technical_dossier_md",
    "export_technical_dossier_html", "export_technical_dossier_json", "export_executive_brief_html",
]
