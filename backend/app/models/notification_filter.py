from typing import Any

from pydantic import BaseModel, field_validator

from app.core.constants import get_severity_value, normalize_severity
from app.core.risk_scoring import is_actionable_vulnerability
from app.services.recommendation.common import live_fixed_version


class NotificationFilter(BaseModel):
    """Which vulnerability findings a recipient wants alerted; all set conditions must hold (AND)."""

    min_severity: str | None = None
    only_actionable: bool = False
    only_with_fix: bool = False

    _normalize_min_severity = field_validator("min_severity")(normalize_severity)

    @property
    def is_empty(self) -> bool:
        return self.min_severity is None and not self.only_actionable and not self.only_with_fix


def finding_view(finding: dict[str, Any]) -> dict[str, Any]:
    """The finding-level facts a filter needs, from announce-projection fields (same notion as the tiles/F1)."""
    details = finding.get("details") or {}
    return {
        "severity": finding.get("severity"),
        "actionable": is_actionable_vulnerability(
            epss_score=details.get("epss_score"),
            is_kev=details.get("in_kev") is True,
            reachable=finding.get("reachable"),
        ),
        "has_fix": bool(live_fixed_version(finding)),
    }


def finding_matches(view: dict[str, Any], f: NotificationFilter) -> bool:
    if f.min_severity and get_severity_value(view.get("severity")) < get_severity_value(f.min_severity):
        return False
    if f.only_actionable and not view.get("actionable"):
        return False
    return not f.only_with_fix or bool(view.get("has_fix"))


def any_finding_matches(views: list[dict[str, Any]], f: NotificationFilter) -> bool:
    return any(finding_matches(view, f) for view in views)
