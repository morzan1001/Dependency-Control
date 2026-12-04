from unittest.mock import AsyncMock, patch

import pytest

from app.models.webhook import Webhook
from app.schemas.webhook import WebhookCreate, WebhookResponse
from app.services.webhooks import webhook_service

HIGH_VIEW = {"severity": "HIGH", "actionable": False, "has_fix": False}
CRIT_ACTIONABLE_FIX = {"severity": "CRITICAL", "actionable": True, "has_fix": True}


def _wh(wid, **f):
    return Webhook(id=wid, url="https://e.com/h", events=["vulnerability.found"], **f)


async def _dispatch(webhooks, finding_views):
    sent = []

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
            high_count=1,
            kev_count=0,
            high_epss_count=0,
            priority_count=2,
            top_vulnerabilities=[],
            finding_views=finding_views,
        )
    return sent


def test_webhook_create_and_response_carry_filter_fields():
    c = WebhookCreate(
        url="https://e.com/h", events=["vulnerability.found"], min_severity="CRITICAL", only_with_fix=True
    )
    d = c.model_dump()
    assert d["min_severity"] == "CRITICAL" and d["only_with_fix"] is True
    resp = WebhookResponse.model_validate(_wh("w", min_severity="HIGH", only_with_fix=True))
    assert resp.min_severity == "HIGH" and resp.only_with_fix is True


def test_defaults_empty_filter():
    c = WebhookCreate(url="https://e.com/h", events=["vulnerability.found"]).model_dump()
    assert c["min_severity"] is None and c["only_with_fix"] is False and c["only_actionable"] is False


@pytest.mark.asyncio
async def test_min_severity_webhook_dropped_on_high_only_scan():
    sent = await _dispatch([_wh("plain"), _wh("crit", min_severity="CRITICAL")], [HIGH_VIEW])
    assert sent == ["plain"]


@pytest.mark.asyncio
async def test_min_severity_webhook_sent_on_critical_scan():
    sent = await _dispatch([_wh("plain"), _wh("crit", min_severity="CRITICAL")], [HIGH_VIEW, CRIT_ACTIONABLE_FIX])
    assert sorted(sent) == ["crit", "plain"]


@pytest.mark.asyncio
async def test_only_with_fix_webhook_dropped_without_fix():
    sent = await _dispatch([_wh("fixonly", only_with_fix=True)], [HIGH_VIEW])
    assert sent == []


@pytest.mark.asyncio
async def test_only_actionable_still_works_via_filter():
    assert await _dispatch([_wh("act", only_actionable=True)], [HIGH_VIEW]) == []
    assert await _dispatch([_wh("act", only_actionable=True)], [CRIT_ACTIONABLE_FIX]) == ["act"]
