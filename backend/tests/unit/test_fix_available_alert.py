from unittest.mock import AsyncMock, patch

import pytest

from app.models.project import Project, ProjectMember
from app.models.webhook import Webhook
from app.services.analysis import notifications
from app.services.notifications.service import NotificationService
from app.services.webhooks import webhook_service
from tests.mocks.fake_mongo import FakeDatabase


def _vuln_doc(scan_id, cve, component, fixed, fid):
    return {
        "_id": fid,
        "scan_id": scan_id,
        "type": "vulnerability",
        "component": component,
        "severity": "HIGH",
        "details": {"vulnerabilities": [{"cve": cve, "severity": "HIGH", "fixed_version": fixed}]},
    }


@pytest.mark.asyncio
async def test_trigger_fix_available_sends_payload():
    sent = []

    async def fake_send(db, webhook, payload, event_type):
        sent.append((event_type, payload))
        return True

    wh = Webhook(id="w", url="https://e.com/h", events=["vulnerability.fix_available"])
    with (
        patch.object(webhook_service, "_get_webhooks_for_event", new=AsyncMock(return_value=[wh])),
        patch.object(webhook_service, "_send_webhook", new=fake_send),
    ):
        await webhook_service.trigger_fix_available(
            db=AsyncMock(),
            scan_id="s",
            project_id="p",
            project_name="P",
            fixable=[{"cve": "CVE-1", "component": "pkg", "fixed_version": "1.2.3"}],
            finding_views=[{"severity": "HIGH", "actionable": False, "has_fix": True}],
        )
    assert sent and sent[0][0] == "vulnerability.fix_available"
    assert sent[0][1]["fix_available_count"] == 1


async def _run_announce(db):
    project = Project(id="proj", name="Proj", team_ids=["t1"])
    current = [_vuln_doc("scan-2", "CVE-1", "pkg-a", "1.2.3", "f-cur")]
    with patch.object(webhook_service, "trigger_fix_available", new=AsyncMock()) as trig:
        await notifications._announce_fix_available(db, "scan-2", project, current)
        return trig


@pytest.mark.asyncio
async def test_announce_fires_when_a_fix_appears_vs_previous_scan():
    db = FakeDatabase()
    import datetime

    await db.scans.insert_one(
        {
            "_id": "scan-1",
            "project_id": "proj",
            "branch": "main",
            "status": "completed",
            "created_at": datetime.datetime(2026, 1, 1),
        }
    )
    await db.scans.insert_one(
        {
            "_id": "scan-2",
            "project_id": "proj",
            "branch": "main",
            "status": "completed",
            "created_at": datetime.datetime(2026, 1, 2),
        }
    )
    await db.findings.insert_one(_vuln_doc("scan-1", "CVE-1", "pkg-a", None, "f-prev"))
    trig = await _run_announce(db)
    trig.assert_awaited_once()
    assert trig.await_args.kwargs["fixable"][0]["fixed_version"] == "1.2.3"


@pytest.mark.asyncio
async def test_announce_silent_without_previous_scan():
    db = FakeDatabase()
    import datetime

    await db.scans.insert_one(
        {
            "_id": "scan-2",
            "project_id": "proj",
            "branch": "main",
            "status": "completed",
            "created_at": datetime.datetime(2026, 1, 2),
        }
    )
    trig = await _run_announce(db)
    trig.assert_not_awaited()


def _recording_service(sent: set[tuple[str, str]]) -> NotificationService:
    service = NotificationService()

    def recorder(channel: str):
        async def send(destination, *_args, **_kwargs):
            sent.add((channel, destination))

        return send

    service.email_provider.send = recorder("email")  # type: ignore[method-assign]
    service.slack_provider.send = recorder("slack")  # type: ignore[method-assign]
    service.mattermost_provider.send = recorder("mattermost")  # type: ignore[method-assign]
    return service


@pytest.mark.asyncio
async def test_announce_reaches_a_member_subscribed_to_the_fix_available_event():
    db = FakeDatabase()
    import datetime

    await db.scans.insert_one(
        {
            "_id": "scan-1",
            "project_id": "proj",
            "branch": "main",
            "status": "completed",
            "created_at": datetime.datetime(2026, 1, 1),
        }
    )
    await db.scans.insert_one(
        {
            "_id": "scan-2",
            "project_id": "proj",
            "branch": "main",
            "status": "completed",
            "created_at": datetime.datetime(2026, 1, 2),
        }
    )
    await db.findings.insert_one(_vuln_doc("scan-1", "CVE-1", "pkg-a", None, "f-prev"))
    await db.users.insert_one(
        {
            "_id": "u-fix",
            "username": "u-fix",
            "email": "u-fix@test.com",
            "is_active": True,
            "permissions": [],
            "notification_preferences": {"vulnerability_fix_available": ["email"]},
        }
    )
    project = Project(id="proj", name="Proj", members=[ProjectMember(user_id="u-fix")])
    current = [_vuln_doc("scan-2", "CVE-1", "pkg-a", "1.2.3", "f-cur")]

    sent: set[tuple[str, str]] = set()
    with (
        patch.object(webhook_service, "trigger_fix_available", new=AsyncMock()),
        patch.object(notifications, "notification_service", _recording_service(sent)),
    ):
        await notifications._announce_fix_available(db, "scan-2", project, current)

    assert sent == {("email", "u-fix@test.com")}
