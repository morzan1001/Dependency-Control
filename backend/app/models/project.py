from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.core.constants import (
    DEFAULT_ACTIVE_ANALYZERS,
    DEFAULT_RETENTION_DAYS,
    PROJECT_ROLE_VIEWER,
    RETENTION_ACTION_DELETE,
    SCAN_STATUS_PENDING,
    ProjectRole,
)
from app.core.notification_prefs import NotificationPreferences
from app.models.base import CreatedAtModel
from app.models.notification_filter import NotificationFilter
from app.models.stats import Stats
from app.models.types import MongoDocument


class ProjectMember(BaseModel):
    user_id: str
    role: ProjectRole = PROJECT_ROLE_VIEWER
    notification_preferences: NotificationPreferences = Field(default_factory=dict)


class Project(MongoDocument, CreatedAtModel):
    name: str
    team_ids: list[str] = Field(default_factory=list, description="Every team that owns this project")
    # Per owner, "manual" or "<provider>:<instance id>"; unconstrained, so an unmigrated value cannot fail every read.
    team_sources: dict[str, str] = Field(default_factory=dict)
    members: list[ProjectMember] = Field(default_factory=list)
    api_key_hash: str | None = Field(None, exclude=True)
    active_analyzers: list[str] = Field(default_factory=lambda: list(DEFAULT_ACTIVE_ANALYZERS))
    stats: Stats | None = None
    # The last scanner post from any branch; the rescan clock is Scan.last_rescanned_at.
    last_scan_at: datetime | None = None
    latest_scan_id: str | None = None
    # Written beside latest_scan_id by sync_project_head: the head is a tag build, as no live branch build could head.
    latest_scan_from_tag: bool = Field(False, exclude=True)
    retention_days: int = DEFAULT_RETENTION_DAYS
    retention_action: str = RETENTION_ACTION_DELETE
    default_branch: str | None = None
    enforce_notification_settings: bool = False
    enforced_notification_preferences: NotificationPreferences = Field(default_factory=dict)
    # Preferences of users who reach the project only through an owning team, keyed by user id.
    notification_overrides: dict[str, NotificationPreferences] = Field(default_factory=dict)
    notification_filter: NotificationFilter | None = None
    gitlab_instance_id: str | None = Field(
        None, description="Reference to GitLabInstance._id. Required if gitlab_project_id is set."
    )
    gitlab_project_id: int | None = Field(
        None, description="GitLab project numeric ID. Must be combined with gitlab_instance_id."
    )
    gitlab_project_path: str | None = Field(
        None, description="GitLab project path (namespace/project). For display purposes."
    )
    gitlab_mr_comments_enabled: bool = Field(
        False, description="Enable posting scan results as comments on merge requests"
    )
    github_instance_id: str | None = Field(
        None, description="Reference to GitHubInstance._id. Required if github_repository_id is set."
    )
    github_repository_id: str | None = Field(
        None, description="GitHub repository numeric ID. Must be combined with github_instance_id."
    )
    github_repository_path: str | None = Field(
        None, description="GitHub repository path (owner/repo). For display purposes."
    )
    github_pr_comments_enabled: bool = Field(
        False, description="Enable posting scan results as comments on pull requests"
    )

    analyzer_settings: dict[str, dict[str, Any]] | None = Field(
        None,
        description="Per-analyzer configuration overrides keyed by analyzer ID.",
    )

    deleted_branches: list[str] = Field(default_factory=list)
    branches_checked_at: datetime | None = None

    rescan_enabled: bool | None = None  # If None, use system default
    rescan_interval: int | None = None  # Hours. If None, use system default


class Scan(MongoDocument, CreatedAtModel):
    project_id: str
    branch: str
    commit_hash: str | None = None

    pipeline_id: int | None = None
    pipeline_iid: int | None = None

    project_url: str | None = None
    pipeline_url: str | None = None
    job_id: int | None = None
    job_started_at: str | None = None
    project_name: str | None = None
    commit_message: str | None = None
    commit_tag: str | None = None
    pipeline_user: str | None = None

    # GridFS references, so the scan document stays small while the raw SBOMs are kept.
    sbom_refs: list[dict[str, Any]] = Field(default_factory=list)
    # Bumped with every SBOM replacement and CBOM post, so a run can tell its inputs were superseded.
    sbom_generation: int | None = None

    # "cbom" once a CBOM was posted to the scan, alone or beside its SBOM; the engine then runs the crypto analyzers.
    scan_type: str | None = None

    status: str = SCAN_STATUS_PENDING
    # Engine re-runs and runs that outlived their worker draw on separate budgets.
    retry_count: int = 0
    stuck_retry_count: int = 0
    worker_id: str | None = None
    # The claim's lease: the holding worker renews it, and housekeeping reclaims a scan once it lapses.
    analysis_started_at: datetime | None = None
    error: str | None = None
    # Analyzers that crashed or returned partial coverage in the last run.
    failed_analyzers: list[str] | None = None
    # Failed post-processor enrichments, which leave the status alone: the only queryable trace of an outage.
    enrichment_failures: list[str] | None = None
    findings_count: int | None = None
    ignored_count: int = 0
    stats: Stats | None = None
    completed_at: datetime | None = None
    updated_at: datetime | None = None

    reachability_pending: bool | None = None

    # Pinned scans are exempt from retention cleanup.
    pinned: bool = False
    # Archive metadata written before this restore is stale: the scan is live again.
    restored_at: datetime | None = None

    # Denormalised 'has a releases row' flag for the scans_released_list index; db.releases is authoritative.
    is_release: bool = False

    is_rescan: bool = False
    original_scan_id: str | None = None
    latest_rescan_id: str | None = None
    # The rescan clock lives here: project.last_scan_at moves with every scanner post, so it never expires.
    last_rescanned_at: datetime | None = None

    # Summary of the latest run (either this scan itself, or the latest re-scan if this is the original)
    latest_run: dict[str, Any] | None = None

    # Prevents premature completion when multiple scanners run.
    last_result_at: datetime | None = None
    received_results: list[str] = Field(default_factory=list)


class AnalysisResult(MongoDocument, CreatedAtModel):
    scan_id: str
    analyzer_name: str
    source: str | None = None
    # Stored bytes of the result; None when its file is gone.
    size: int | None = None
