from typing import Any, TypedDict


class ScanPayload(TypedDict):
    id: str
    url: str


class ProjectPayload(TypedDict):
    id: str
    name: str


class BaseWebhookPayload(TypedDict):
    event: str
    timestamp: str
    scan: ScanPayload
    project: ProjectPayload


class FindingsStats(TypedDict):
    total: int
    stats: dict[str, Any]


class ScanCompletedPayload(BaseWebhookPayload):
    findings: FindingsStats
    scan_status: str
    failed_analyzers: list[str]
    revision: int


class VulnerabilityInfo(TypedDict):
    critical: int
    high: int
    kev: int
    high_epss: int
    priority: int
    actionable: int
    top: list[dict[str, Any]]


class VulnerabilityFoundPayload(BaseWebhookPayload):
    vulnerabilities: VulnerabilityInfo


class FixAvailablePayload(BaseWebhookPayload):
    fix_available_count: int
    fix_available: list[dict[str, Any]]


class AnalysisFailedPayload(BaseWebhookPayload):
    error: str


class TestWebhookPayload(BaseWebhookPayload):
    test: bool
    message: str
