"""Compatibility facade using the module name specified in the project PDF."""
from core.correlation import find_alert_clusters, get_entity_blast_radius, correlate_alerts
from core.scoring import calculate_case_risk_score

__all__ = ["find_alert_clusters", "get_entity_blast_radius", "correlate_alerts", "calculate_case_risk_score"]
