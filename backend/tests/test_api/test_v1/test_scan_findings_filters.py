import pytest

from app.api.v1.endpoints.projects import _build_scan_findings_match
from app.core.constants import EPSS_HIGH_THRESHOLD, EPSS_MEDIUM_THRESHOLD
from app.core.risk_scoring import is_deprioritized_vulnerability
from app.services.analysis.stats import build_epss_kev_summary
from tests.mocks.fake_mongo import FakeDatabase

SCAN = "scan-1"


def _vuln(fid, maturity, epss, *, in_kev=False, reachable=None, sev="HIGH"):
    details = {"in_kev": in_kev}
    if epss is not None:  # a CVE absent from EPSS has no stored score, like real enrichment
        details["epss_score"] = epss
    if maturity is not None:
        details["exploit_maturity"] = maturity
    return {
        "_id": fid,
        "scan_id": SCAN,
        "type": "vulnerability",
        "severity": sev,
        "reachable": reachable,
        "details": details,
    }


# Rollup bands set to agree with epss, as enrichment produces them for unwaived findings.
SEED = [
    _vuln("f1", "weaponized", 0.6, in_kev=True),
    _vuln("f2", "active", 0.2, in_kev=True),
    _vuln("f3", "high", 0.5),
    _vuln("f4", "medium", 0.05),
    _vuln("f5", "low", 0.005),
    _vuln("f6", None, None),  # no epss, no kev -> summary counts as "unknown", field absent
    _vuln("f7", "low", 0.005, reachable=False),
    {"_id": "s1", "scan_id": SCAN, "type": "secret", "severity": "HIGH", "details": {}},  # no exploit_maturity
]


async def _count(query):
    db = FakeDatabase()
    for doc in SEED:
        await db.findings.insert_one(dict(doc))
    return len(await db.findings.find(query).to_list(None))


# --- query shape ---


def test_maturity_equality_implies_vulnerability():
    q = _build_scan_findings_match(SCAN, maturity="active")
    assert q["type"] == "vulnerability"
    assert q["details.exploit_maturity"] == "active"


def test_maturity_unknown_matches_absent_or_unknown():
    q = _build_scan_findings_match(SCAN, maturity="unknown")
    assert q["type"] == "vulnerability"
    unknown_or = {"$or": [{"details.exploit_maturity": {"$exists": False}}, {"details.exploit_maturity": "unknown"}]}
    assert unknown_or in q["$and"]


def test_epss_medium_uses_bucket_bounds():
    q = _build_scan_findings_match(SCAN, epss="medium")
    assert q["details.epss_score"] == {"$gte": EPSS_MEDIUM_THRESHOLD, "$lt": EPSS_HIGH_THRESHOLD}


def test_deprioritized_shape_does_not_clobber_search_or():
    q = _build_scan_findings_match(SCAN, priority="deprioritized", search="log4j")
    assert q["type"] == "vulnerability"
    # deprioritized condition rides in $and so the search $or is untouched
    assert any("reachable" in str(c) or "epss_score" in str(c) for c in q["$and"])
    assert "$or" in q and any("component" in str(c) for c in q["$or"])


# --- parity: filter count == what the views show ---


@pytest.mark.asyncio
@pytest.mark.parametrize("band", ["weaponized", "active", "high", "medium", "low", "unknown"])
async def test_maturity_filter_matches_summary_band(band):
    summary = build_epss_kev_summary([d for d in SEED if d["type"] == "vulnerability"], {})
    assert await _count(_build_scan_findings_match(SCAN, maturity=band)) == summary["exploit_maturity"][band]


@pytest.mark.asyncio
@pytest.mark.parametrize("band", ["high", "medium", "low"])
async def test_epss_filter_matches_summary_band(band):
    summary = build_epss_kev_summary([d for d in SEED if d["type"] == "vulnerability"], {})
    assert await _count(_build_scan_findings_match(SCAN, epss=band)) == summary["epss_scores"][band]


@pytest.mark.asyncio
async def test_deprioritized_filter_matches_the_predicate():
    expected = sum(
        1
        for d in SEED
        if d["type"] == "vulnerability"
        and is_deprioritized_vulnerability(
            epss_score=d["details"].get("epss_score"), is_kev=d["details"]["in_kev"], reachable=d["reachable"]
        )
    )
    assert expected == 2
    assert await _count(_build_scan_findings_match(SCAN, priority="deprioritized")) == expected


@pytest.mark.asyncio
async def test_maturity_unknown_ignores_non_vulnerability_findings():
    # The secret finding also lacks exploit_maturity; it must not be counted as an unknown-maturity vuln.
    assert await _count(_build_scan_findings_match(SCAN, maturity="unknown")) == 1


@pytest.mark.asyncio
async def test_epss_low_excludes_findings_without_a_score():
    # f6 has no epss_score; it must fall in no epss band.
    assert await _count(_build_scan_findings_match(SCAN, epss="low")) == 2


# --- vulnerability-only filters under a category ---


async def _count_in(docs, query):
    db = FakeDatabase()
    for doc in docs:
        await db.findings.insert_one(dict(doc))
    return len(await db.findings.find(query).to_list(None))


@pytest.mark.asyncio
async def test_unknown_maturity_on_security_category_excludes_malware():
    malware = {"_id": "m1", "scan_id": SCAN, "type": "malware", "severity": "CRITICAL", "details": {}}
    docs = [_vuln("v1", None, None), malware]
    query = _build_scan_findings_match(SCAN, category="security", maturity="unknown")
    assert await _count_in(docs, query) == 1


def test_vuln_filters_on_a_category_without_vulnerabilities_match_nothing():
    query = _build_scan_findings_match(SCAN, category="sast", epss="low")
    assert query["type"] == {"$in": []}


def test_explicit_vulnerability_type_is_kept():
    query = _build_scan_findings_match(SCAN, type="vulnerability", priority="kev")
    assert query["type"] == "vulnerability"


def test_a_non_vulnerability_type_with_a_vuln_filter_matches_nothing():
    query = _build_scan_findings_match(SCAN, type="malware", maturity="active")
    assert query["type"] == {"$in": []}
