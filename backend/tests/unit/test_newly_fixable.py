from app.services.analysis.notifications import newly_fixable


def _vuln(cve: str, component: str, fixed: str | None, severity: str = "HIGH") -> dict:
    return {
        "type": "vulnerability",
        "component": component,
        "severity": severity,
        "details": {"vulnerabilities": [{"cve": cve, "severity": severity, "fixed_version": fixed}]},
    }


def test_finding_that_gained_a_fix_is_newly_fixable():
    prev = [_vuln("CVE-1", "pkg-a", None)]
    curr = [_vuln("CVE-1", "pkg-a", "1.2.3")]
    assert [f["component"] for f in newly_fixable(curr, prev)] == ["pkg-a"]


def test_finding_already_fixable_before_is_not_reported():
    prev = [_vuln("CVE-1", "pkg-a", "1.2.3")]
    curr = [_vuln("CVE-1", "pkg-a", "1.2.3")]
    assert newly_fixable(curr, prev) == []


def test_new_finding_that_arrives_with_a_fix_is_reported():
    prev: list[dict] = []
    curr = [_vuln("CVE-9", "pkg-new", "2.0.0")]
    assert [f["component"] for f in newly_fixable(curr, prev)] == ["pkg-new"]


def test_finding_still_without_a_fix_is_not_reported():
    prev = [_vuln("CVE-1", "pkg-a", None)]
    curr = [_vuln("CVE-1", "pkg-a", None)]
    assert newly_fixable(curr, prev) == []


def test_non_vulnerability_findings_are_ignored():
    curr = [{"type": "secret", "component": "x", "details": {}}]
    assert newly_fixable(curr, []) == []
