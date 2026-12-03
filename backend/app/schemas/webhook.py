"""Webhook API schemas and the network-free validators they apply."""

import ipaddress
import re
from datetime import datetime
from typing import Annotated
from urllib.parse import urlparse

import httpx
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, computed_field, field_validator

from app.core.config import settings
from app.core.constants import (
    SEVERITY_ORDER,
    WEBHOOK_ACCEPTED_EVENT_NAMES,
    WEBHOOK_BLOCKED_HOSTNAMES,
    WEBHOOK_EVENT_ALIASES,
    WEBHOOK_EVENT_SCAN_COMPLETED,
    WEBHOOK_LOOPBACK_HOSTS,
    WEBHOOK_VALID_EVENTS,
    WebhookType,
)
from app.schemas._not_null import reject_null

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_VALUE = re.compile(r"[\x20-\x7e\xa0-\xff]*")
_RESERVED_HEADER_NAMES = frozenset(
    {"content-type", "content-length", "transfer-encoding", "host", "user-agent", "accept-encoding"}
)


def is_blocked_ip(ip: IPAddress) -> bool:
    site_local = isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local
    # is_global is False for carrier-grade NAT but True for multicast, reserved IPv6 blocks and site-local fec0::/10.
    return not ip.is_global or ip.is_multicast or ip.is_reserved or site_local


def _parse_ip(host: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def validate_webhook_url(url: str) -> str:
    if not url:
        raise ValueError("URL cannot be empty")

    try:
        parsed = httpx.URL(url)
    except httpx.InvalidURL as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc

    scheme = parsed.scheme
    if scheme not in ("http", "https"):
        raise ValueError("Webhook URL scheme must be http or https")

    # The A-label is what delivery resolves, so lookalike spellings of loopback or metadata names are caught here.
    host = parsed.raw_host.decode("ascii")
    if not host:
        raise ValueError("Webhook URL must have a hostname")

    if host in WEBHOOK_BLOCKED_HOSTNAMES:
        raise ValueError(f"Webhook host '{host}' is not an allowed target")

    is_loopback_host = host in WEBHOOK_LOOPBACK_HOSTS

    if is_loopback_host and not settings.WEBHOOK_ALLOW_LOCALHOST:
        raise ValueError("Localhost webhook targets are disabled in this environment")

    if scheme == "http" and not is_loopback_host:
        raise ValueError("Plain HTTP is only allowed for loopback hosts")

    ip = _parse_ip(host)
    if ip is not None and not is_loopback_host and is_blocked_ip(ip):
        raise ValueError(f"Webhook host '{host}' is in a private, reserved, or link-local range")

    return url


def validate_webhook_events(events: list[str]) -> list[str]:
    if not events:
        raise ValueError("At least one event type is required")

    invalid_events = [e for e in events if e not in WEBHOOK_ACCEPTED_EVENT_NAMES]
    if invalid_events:
        raise ValueError(f"Invalid event types: {invalid_events}. Valid events: {WEBHOOK_VALID_EVENTS}")
    return list(dict.fromkeys(WEBHOOK_EVENT_ALIASES.get(e, e) for e in events))


def validate_webhook_event_type(event_type: str) -> str:
    if event_type not in WEBHOOK_ACCEPTED_EVENT_NAMES:
        raise ValueError(f"Invalid event type: {event_type}. Valid events: {WEBHOOK_VALID_EVENTS}")
    return WEBHOOK_EVENT_ALIASES.get(event_type, event_type)


def validate_webhook_headers(headers: dict[str, str]) -> dict[str, str]:
    """Delivery sends custom headers as latin-1 beside its own protocol headers, which they may not shadow."""
    for name, value in headers.items():
        lowered = name.lower()
        if not _HEADER_NAME.fullmatch(name) or lowered in _RESERVED_HEADER_NAMES or lowered.startswith("x-webhook-"):
            raise ValueError(f"Header name '{name}' is not allowed")
        if not _HEADER_VALUE.fullmatch(value) or value != value.strip(" "):
            raise ValueError(f"Header '{name}' must be printable latin-1 text without surrounding spaces")
    return headers


def detect_webhook_type(url: str) -> WebhookType:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""

    if hostname == "hooks.slack.com" and path.startswith("/services/"):
        return "slack"
    if hostname == "webhook.office.com" or hostname.endswith(".webhook.office.com"):
        return "teams"
    if (hostname == "logic.azure.com" or hostname.endswith(".logic.azure.com")) and "/workflows/" in path:
        return "teams"
    if (hostname == "api.powerplatform.com" or hostname.endswith(".api.powerplatform.com")) and "/workflows/" in path:
        return "teams"
    return "generic"


def validate_min_severity(severity: str | None) -> str | None:
    if severity is None:
        return None
    normalized = severity.upper()
    if normalized not in SEVERITY_ORDER:
        raise ValueError(f"Invalid severity '{severity}'. Valid severities: {sorted(SEVERITY_ORDER)}")
    return normalized


WebhookUrl = Annotated[str, AfterValidator(validate_webhook_url)]
WebhookEvents = Annotated[list[str], AfterValidator(validate_webhook_events)]
WebhookHeaders = Annotated[dict[str, str], AfterValidator(validate_webhook_headers)]
MinSeverity = Annotated[str | None, AfterValidator(validate_min_severity)]


class WebhookCreate(BaseModel):
    url: WebhookUrl
    events: WebhookEvents
    secret: str | None = None
    headers: WebhookHeaders | None = None
    only_actionable: bool = False
    min_severity: MinSeverity = None
    only_with_fix: bool = False
    webhook_type: WebhookType | None = None


class WebhookUpdate(BaseModel):
    """Only the sent fields change; a null clears secret or headers and is refused for the rest."""

    url: WebhookUrl | None = None
    events: WebhookEvents | None = None
    is_active: bool | None = None
    secret: str | None = None
    headers: WebhookHeaders | None = None
    only_actionable: bool | None = None
    min_severity: MinSeverity = None
    only_with_fix: bool | None = None
    webhook_type: WebhookType | None = None

    _not_null = field_validator("url", "events", "is_active", "only_actionable", "only_with_fix", "webhook_type")(reject_null)


class WebhookResponse(BaseModel):
    """Withholds the HMAC signing secret and reports only whether one is set."""

    id: str
    project_id: str | None = None
    team_id: str | None = None
    url: str
    events: list[str]
    headers: dict[str, str] | None = None
    is_active: bool
    only_actionable: bool = False
    min_severity: str | None = None
    only_with_fix: bool = False
    created_at: datetime
    last_triggered_at: datetime | None = None
    last_failure_at: datetime | None = None
    webhook_type: WebhookType
    secret: str | None = Field(default=None, exclude=True)

    model_config = ConfigDict(from_attributes=True)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def secret_configured(self) -> bool:
        return bool(self.secret)


class WebhookTestRequest(BaseModel):
    event_type: str = WEBHOOK_EVENT_SCAN_COMPLETED

    _event_type_valid = field_validator("event_type")(validate_webhook_event_type)


class WebhookTestResponse(BaseModel):
    success: bool
    status_code: int | None = None
    error: str | None = None
    response_time_ms: float | None = None
