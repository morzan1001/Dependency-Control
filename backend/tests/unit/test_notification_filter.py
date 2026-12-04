from app.models.notification_filter import (
    NotificationFilter,
    any_finding_matches,
    finding_matches,
    finding_view,
)
from app.services.analysis.engine import _ANNOUNCED_FINDING_PROJECTION


def _proj_finding(severity, *, in_kev=False, epss=None, reachable=None, fixed=None):
    # Announce-projection shape: only the projected fields exist.
    return {
        "type": "vulnerability",
        "component": "pkg",
        "version": "1.0",
        "severity": severity,
        "reachable": reachable,
        "details": {
            "in_kev": in_kev,
            "epss_score": epss,
            "vulnerabilities": [{"id": "CVE-1", "severity": severity, "fixed_version": fixed}],
        },
    }


def test_projection_includes_filter_fields():
    for key in (
        "severity",
        "reachable",
        "details.in_kev",
        "details.epss_score",
        "details.vulnerabilities.fixed_version",
    ):
        assert key in _ANNOUNCED_FINDING_PROJECTION, key


def test_finding_view_from_projection_shape():
    v = finding_view(_proj_finding("HIGH", in_kev=True, epss=0.5, reachable=True, fixed="2.0"))
    assert v == {"severity": "HIGH", "actionable": True, "has_fix": True}


def test_actionable_excludes_unreachable():
    v = finding_view(_proj_finding("CRITICAL", in_kev=True, reachable=False, fixed="2.0"))
    assert v["actionable"] is False


def test_has_fix_false_without_fixed_version():
    v = finding_view(_proj_finding("HIGH", fixed=None))
    assert v["has_fix"] is False


def test_min_severity_uses_canonical_order():
    f = NotificationFilter(min_severity="HIGH")
    assert finding_matches({"severity": "MEDIUM", "actionable": True, "has_fix": True}, f) is False
    assert finding_matches({"severity": "CRITICAL", "actionable": False, "has_fix": False}, f) is True
    assert finding_matches({"severity": None, "actionable": True, "has_fix": True}, f) is False


def test_only_actionable_and_only_with_fix_and_compose():
    f = NotificationFilter(min_severity="HIGH", only_actionable=True, only_with_fix=True)
    assert finding_matches({"severity": "CRITICAL", "actionable": True, "has_fix": True}, f) is True
    assert finding_matches({"severity": "CRITICAL", "actionable": True, "has_fix": False}, f) is False
    assert finding_matches({"severity": "CRITICAL", "actionable": False, "has_fix": True}, f) is False


def test_empty_filter_matches_anything():
    assert finding_matches({"severity": "LOW", "actionable": False, "has_fix": False}, NotificationFilter()) is True
    assert (
        any_finding_matches([{"severity": "LOW", "actionable": False, "has_fix": False}], NotificationFilter()) is True
    )
    assert any_finding_matches([], NotificationFilter()) is False
