from unittest.mock import AsyncMock, patch

import pytest

from app.models.webhook import Webhook
from app.schemas.webhook import WebhookCreate, WebhookResponse
from app.services.webhooks import webhook_service


def _wh(wid: str, only_actionable: bool) -> Webhook:
    return Webhook(
        id=wid, url="https://example.com/hook", events=["vulnerability.found"], only_actionable=only_actionable
    )


def test_webhook_create_carries_only_actionable():
    c = WebhookCreate(url="https://example.com/h", events=["vulnerability.found"], only_actionable=True)
    assert c.model_dump()["only_actionable"] is True


def test_webhook_only_actionable_defaults_false():
    assert (
        WebhookCreate(url="https://example.com/h", events=["vulnerability.found"]).model_dump()["only_actionable"]
        is False
    )
    assert Webhook(url="https://example.com/h", events=["x"]).only_actionable is False


def test_webhook_response_reports_only_actionable():
    resp = WebhookResponse.model_validate(_wh("w1", True))
    assert resp.only_actionable is True


@pytest.mark.asyncio
async def test_only_actionable_webhook_skipped_when_no_actionable():
    webhooks = [_wh("plain", False), _wh("strict", True)]
    sent: list[str] = []

    async def fake_send(db, webhook, payload, event_type):
        sent.append(webhook.id)
        return True

    with (
        patch.object(webhook_service, "_get_webhooks_for_event", new=AsyncMock(return_value=webhooks)),
        patch.object(webhook_service, "_send_webhook", new=fake_send),
    ):
        await webhook_service.trigger_vulnerability_found(
            db=AsyncMock(),
            scan_id="s",
            project_id="p",
            project_name="P",
            critical_count=1,
            high_count=0,
            kev_count=0,
            high_epss_count=0,
            priority_count=1,
            top_vulnerabilities=[],
            finding_views=[{"severity": "CRITICAL", "actionable": False, "has_fix": False}],
        )
    assert sent == ["plain"]


@pytest.mark.asyncio
async def test_only_actionable_webhook_sent_when_actionable_present():
    webhooks = [_wh("plain", False), _wh("strict", True)]
    sent: list[str] = []

    async def fake_send(db, webhook, payload, event_type):
        sent.append(webhook.id)
        return True

    with (
        patch.object(webhook_service, "_get_webhooks_for_event", new=AsyncMock(return_value=webhooks)),
        patch.object(webhook_service, "_send_webhook", new=fake_send),
    ):
        await webhook_service.trigger_vulnerability_found(
            db=AsyncMock(),
            scan_id="s",
            project_id="p",
            project_name="P",
            critical_count=1,
            high_count=0,
            kev_count=1,
            high_epss_count=0,
            priority_count=1,
            top_vulnerabilities=[],
            finding_views=[{"severity": "CRITICAL", "actionable": True, "has_fix": False}],
        )
    assert sorted(sent) == ["plain", "strict"]
