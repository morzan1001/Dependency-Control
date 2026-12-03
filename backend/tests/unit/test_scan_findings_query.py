from app.api.v1.endpoints.projects import (
    _build_scan_findings_match,
    _scan_findings_sort_stages,
)


class TestBuildScanFindingsMatch:
    def test_minimal_query_only_filters_by_scan_id(self):
        match = _build_scan_findings_match("scan-1")
        assert match == {"scan_id": "scan-1"}

    def test_waived_true_filters_for_waived_findings(self):
        match = _build_scan_findings_match("scan-1", waived=True)
        assert match["waived"] is True

    def test_waived_false_filters_for_active_findings(self):
        match = _build_scan_findings_match("scan-1", waived=False)
        assert match["waived"] is False

    def test_waived_none_omits_filter_entirely(self):
        match = _build_scan_findings_match("scan-1", waived=None)
        assert "waived" not in match

    def test_other_filters_still_compose(self):
        match = _build_scan_findings_match(
            "scan-1",
            severity="high",
            type="vulnerability",
            waived=False,
        )
        assert match["scan_id"] == "scan-1"
        assert match["severity"] == "HIGH"
        assert match["type"] == "vulnerability"
        assert match["waived"] is False

    def test_hide_info_alone_excludes_info(self):
        match = _build_scan_findings_match("scan-1", hide_info=True)
        assert match["severity"] == {"$ne": "INFO"}

    def test_explicit_severity_wins_over_hide_info(self):
        # An explicit severity filter must not be clobbered by hide_info; HIGH already excludes INFO.
        match = _build_scan_findings_match("scan-1", severity="high", hide_info=True)
        assert match["severity"] == "HIGH"

    def test_severity_info_with_hide_info_matches_nothing(self):
        # Caller asked for INFO but also to hide it: resolve to an empty result rather than silently pick one.
        match = _build_scan_findings_match("scan-1", severity="info", hide_info=True)
        assert match["severity"] == {"$in": []}

    def test_hide_historical_secrets_excludes_history_only_secrets(self):
        match = _build_scan_findings_match("scan-1", hide_historical_secrets=True)
        assert match["$nor"] == [{"type": "secret", "details.in_current_tree": False}]

    def test_hide_historical_secrets_default_omits_filter(self):
        match = _build_scan_findings_match("scan-1")
        assert "$nor" not in match

    def test_hide_historical_secrets_composes_with_secret_category(self):
        # On the secrets tab (type=secret) the exclusion still narrows to in-tree/unknown secrets.
        match = _build_scan_findings_match("scan-1", category="secret", hide_historical_secrets=True)
        assert match["type"] == {"$in": ["secret"]}
        assert match["$nor"] == [{"type": "secret", "details.in_current_tree": False}]


class TestScanFindingsSortStages:
    """finding_id is not unique per scan, so every sort ends on _id for stable pagination."""

    @staticmethod
    def _sort(sort_by: str, sort_dir: int) -> dict:
        return _scan_findings_sort_stages(sort_by, sort_dir)[-1]["$sort"]

    def test_severity_sort_has_unique_tiebreaker(self):
        assert self._sort("severity", -1) == {
            "severity_rank": -1,
            "_folded.component": 1,
            "component": 1,
            "_id": 1,
        }

    def test_component_sort_has_unique_tiebreaker(self):
        assert self._sort("component", 1) == {"_folded.component": 1, "component": 1, "_id": 1}

    def test_legacy_vuln_id_maps_to_finding_id_with_unique_tiebreaker(self):
        assert self._sort("vuln_id", -1) == {"finding_id": -1, "_id": 1}

    def test_scanner_maps_to_first_scanner_scalar(self):
        assert self._sort("scanner", 1) == {"first_scanner": 1, "_id": 1}

    def test_unknown_sort_by_falls_back_to_severity(self):
        assert self._sort("does_not_exist", -1) == self._sort("severity", -1)


class TestScanFindingsPipelineKeepsId:
    """_id must survive into the $sort for the tiebreaker but be excluded from the returned data."""

    def test_id_not_dropped_before_sort_and_excluded_from_data(self):
        from app.api.v1.endpoints.projects import _build_scan_findings_pipeline

        pipeline = _build_scan_findings_pipeline({"scan_id": "s"}, sort_by="severity", sort_dir=-1, skip=0, limit=50)
        sort_idx = next(i for i, st in enumerate(pipeline) if "$sort" in st)
        pre_sort_projects = [st["$project"] for st in pipeline[:sort_idx] if "$project" in st]
        assert all(p.get("_id") != 0 for p in pre_sort_projects)
        data_project = pipeline[-1]["$project"]
        assert data_project.get("_id") == 0
        assert data_project.get("first_scanner") == 0
        assert data_project.get("_folded") == 0


class TestScanFindingsDirectOnly:
    def _pipeline(self, direct_only: bool):
        from app.api.v1.endpoints.projects import _build_scan_findings_pipeline

        return _build_scan_findings_pipeline(
            {"scan_id": "s"}, sort_by="severity", sort_dir=-1, skip=0, limit=50, direct_only=direct_only
        )

    def test_direct_only_adds_direct_match_after_addfields(self):
        pipeline = self._pipeline(True)
        addfields_idx = next(i for i, st in enumerate(pipeline) if "direct" in st.get("$addFields", {}))
        direct_matches = [i for i, st in enumerate(pipeline) if st.get("$match", {}).get("direct") == {"$ne": False}]
        assert direct_matches, "expected a $match on direct when direct_only is set"
        # Must run after direct is computed and before pagination.
        assert direct_matches[0] > addfields_idx
        skip_idx = next(i for i, st in enumerate(pipeline) if "$skip" in st)
        assert direct_matches[0] < skip_idx

    def test_default_keeps_transitive_findings(self):
        pipeline = self._pipeline(False)
        assert not any(st.get("$match", {}).get("direct") == {"$ne": False} for st in pipeline)


class TestPriorityFilter:
    def test_priority_kev_matches_in_kev_vulnerabilities(self):
        match = _build_scan_findings_match("scan-1", priority="kev")
        assert match["details.in_kev"] is True
        assert match["type"] == "vulnerability"

    def test_priority_actionable_requires_exploitable_and_not_unreachable(self):
        match = _build_scan_findings_match("scan-1", priority="actionable")
        assert match["type"] == "vulnerability"
        assert match["reachable"] == {"$ne": False}
        assert {"$or": [{"details.in_kev": True}, {"details.epss_score": {"$gte": 0.1}}]} in match["$and"]

    def test_priority_actionable_combines_with_severity(self):
        match = _build_scan_findings_match("scan-1", priority="actionable", severity="critical")
        assert match["severity"] == "CRITICAL"
        assert match["reachable"] == {"$ne": False}

    def test_priority_actionable_and_search_coexist(self):
        match = _build_scan_findings_match("scan-1", priority="actionable", search="log4j")
        assert "$or" in match  # search
        assert any("$or" in clause for clause in match["$and"])  # exploitable

    def test_no_priority_leaves_no_priority_clauses(self):
        match = _build_scan_findings_match("scan-1")
        assert "details.in_kev" not in match and "$and" not in match
