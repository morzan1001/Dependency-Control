import pytest

from app.models.notification_filter import NotificationFilter
from app.models.project import Project, ProjectMember
from app.services.notifications.service import NotificationService

_EVENT = "vulnerability_found"
_ALL_CHANNELS = ["email", "slack", "mattermost"]
_MUTED = {"analysis_completed": [], _EVENT: []}


async def _seed_user(
    db,
    uid: str,
    *,
    active: bool = True,
    prefs: dict | None = None,
    slack: str | None = None,
    nfilter: dict | None = None,
) -> None:
    await db.users.insert_one(
        {
            "_id": uid,
            "username": uid,
            "email": f"{uid}@test.com",
            "slack_username": slack or uid,
            "mattermost_username": uid,
            "is_active": active,
            "permissions": [],
            "notification_preferences": prefs or {},
            "notification_filter": nfilter,
        }
    )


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


async def _notify(db, project: Project) -> set[tuple[str, str]]:
    sent: set[tuple[str, str]] = set()
    await _recording_service(sent).notify_project_members(project, _EVENT, "s", "m", db)
    return sent


async def _notify_views(db, project: Project, views: list[dict]) -> set[tuple[str, str]]:
    sent: set[tuple[str, str]] = set()
    await _recording_service(sent).notify_project_members(project, _EVENT, "s", "m", db, finding_views=views)
    return sent


_CRITICAL_VIEW = {"severity": "CRITICAL", "actionable": True, "has_fix": True}
_HIGH_VIEW = {"severity": "HIGH", "actionable": False, "has_fix": False}


def _on_every_channel(uid: str) -> set[tuple[str, str]]:
    return {("email", f"{uid}@test.com"), ("slack", uid), ("mattermost", uid)}


@pytest.mark.asyncio
async def test_deactivated_direct_and_team_members_are_sent_nothing_on_any_channel(db):
    for uid in ("u-direct", "u-team"):
        await _seed_user(db, uid, prefs={_EVENT: _ALL_CHANNELS})
    for uid in ("u-direct-gone", "u-team-gone"):
        await _seed_user(db, uid, active=False, prefs={_EVENT: _ALL_CHANNELS})
    await db.teams.insert_one(
        {"_id": "alpha", "name": "Alpha", "members": [{"user_id": "u-team"}, {"user_id": "u-team-gone"}]}
    )
    project = Project(
        id="p",
        name="p",
        team_ids=["alpha"],
        members=[ProjectMember(user_id="u-direct"), ProjectMember(user_id="u-direct-gone")],
    )

    assert await _notify(db, project) == _on_every_channel("u-direct") | _on_every_channel("u-team")


@pytest.mark.asyncio
async def test_a_member_who_muted_the_project_is_sent_nothing_despite_their_account_preferences(db):
    await _seed_user(db, "u-muted", prefs={_EVENT: ["email"]})
    await _seed_user(db, "u-default", prefs={_EVENT: ["email"]})
    project = Project(
        id="p",
        name="p",
        members=[
            ProjectMember(user_id="u-muted", notification_preferences=_MUTED),
            ProjectMember(user_id="u-default"),
        ],
    )

    assert await _notify(db, project) == {("email", "u-default@test.com")}


@pytest.mark.asyncio
async def test_a_team_member_who_muted_the_project_is_sent_nothing(db):
    await _seed_user(db, "u-team", prefs={_EVENT: ["email"]})
    await db.teams.insert_one({"_id": "alpha", "name": "Alpha", "members": [{"user_id": "u-team"}]})
    project = Project(id="p", name="p", team_ids=["alpha"], notification_overrides={"u-team": _MUTED})

    assert await _notify(db, project) == set()


@pytest.mark.asyncio
async def test_the_projects_enforced_preferences_reach_every_member_whatever_the_admins_own_are(db):
    await _seed_user(db, "u-admin")
    await _seed_user(db, "u-member", prefs={_EVENT: ["email"]})
    await _seed_user(db, "u-team")
    await db.teams.insert_one({"_id": "alpha", "name": "Alpha", "members": [{"user_id": "u-team", "role": "admin"}]})
    project = Project(
        id="p",
        name="p",
        team_ids=["alpha"],
        enforce_notification_settings=True,
        enforced_notification_preferences={_EVENT: ["mattermost"]},
        notification_overrides={"u-team": {_EVENT: ["slack"]}},
        members=[
            ProjectMember(user_id="u-admin", role="admin", notification_preferences={_EVENT: ["email"]}),
            ProjectMember(user_id="u-member", notification_preferences={_EVENT: ["slack"]}),
        ],
    )

    assert await _notify(db, project) == {("mattermost", uid) for uid in ("u-admin", "u-member", "u-team")}


@pytest.mark.parametrize("enforced", [{}, _MUTED, {"analysis_completed": ["email"]}], ids=["unset", "muted", "other"])
@pytest.mark.asyncio
async def test_enforcement_without_a_channel_for_the_event_sends_nothing_and_reads_nothing(db, enforced):
    project = Project(
        id="p",
        name="p",
        enforce_notification_settings=True,
        enforced_notification_preferences=enforced,
        members=[ProjectMember(user_id="u-admin", role="admin", notification_preferences={_EVENT: ["email"]})],
    )
    db.users.find = db.system_settings.find_one = None

    assert await _notify(db, project) == set()


@pytest.mark.asyncio
async def test_nobody_subscribed_reads_no_settings(db):
    await _seed_user(db, "u-member")
    db.system_settings.find_one = None

    assert await _notify(db, Project(id="p", name="p", members=[ProjectMember(user_id="u-member")])) == set()


@pytest.mark.asyncio
async def test_a_member_filter_drops_an_alert_whose_findings_miss_its_minimum_severity(db):
    await _seed_user(db, "u-strict", prefs={_EVENT: ["email"]}, nfilter={"min_severity": "CRITICAL"})
    await _seed_user(db, "u-open", prefs={_EVENT: ["email"]})
    project = Project(
        id="p",
        name="p",
        members=[ProjectMember(user_id="u-strict"), ProjectMember(user_id="u-open")],
    )

    assert await _notify_views(db, project, [_HIGH_VIEW]) == {("email", "u-open@test.com")}


@pytest.mark.asyncio
async def test_a_member_filter_passes_an_alert_whose_findings_meet_its_minimum_severity(db):
    await _seed_user(db, "u-strict", prefs={_EVENT: ["email"]}, nfilter={"min_severity": "CRITICAL"})
    project = Project(id="p", name="p", members=[ProjectMember(user_id="u-strict")])

    assert await _notify_views(db, project, [_CRITICAL_VIEW]) == {("email", "u-strict@test.com")}


@pytest.mark.asyncio
async def test_without_finding_views_a_member_filter_is_ignored(db):
    await _seed_user(db, "u-strict", prefs={_EVENT: ["email"]}, nfilter={"min_severity": "CRITICAL"})
    project = Project(id="p", name="p", members=[ProjectMember(user_id="u-strict")])

    assert await _notify(db, project) == {("email", "u-strict@test.com")}


_CRITICAL_DEFAULT = NotificationFilter(min_severity="CRITICAL")
_EMPTY_FILTER = {"min_severity": None, "only_actionable": False, "only_with_fix": False}


@pytest.mark.parametrize(("views", "reached"), [([_HIGH_VIEW], False), ([_CRITICAL_VIEW], True)], ids=["miss", "meet"])
@pytest.mark.asyncio
async def test_the_project_default_filters_alerts_for_direct_and_team_members_without_a_filter(db, views, reached):
    for uid in ("u-direct", "u-team"):
        await _seed_user(db, uid, prefs={_EVENT: ["email"]})
    await db.teams.insert_one({"_id": "alpha", "name": "Alpha", "members": [{"user_id": "u-team"}]})
    project = Project(
        id="p",
        name="p",
        team_ids=["alpha"],
        members=[ProjectMember(user_id="u-direct")],
        notification_filter=_CRITICAL_DEFAULT,
    )

    expected = {("email", "u-direct@test.com"), ("email", "u-team@test.com")} if reached else set()
    assert await _notify_views(db, project, views) == expected


@pytest.mark.asyncio
async def test_a_members_own_filter_wins_over_the_project_default(db):
    await _seed_user(db, "u-member", prefs={_EVENT: ["email"]}, nfilter={"min_severity": "LOW"})
    project = Project(
        id="p", name="p", members=[ProjectMember(user_id="u-member")], notification_filter=_CRITICAL_DEFAULT
    )

    assert await _notify_views(db, project, [_HIGH_VIEW]) == {("email", "u-member@test.com")}


@pytest.mark.parametrize("own", [{"only_actionable": True}, {"only_with_fix": True}], ids=["actionable", "with-fix"])
@pytest.mark.asyncio
async def test_an_own_filter_of_a_single_flag_wins_over_the_project_default(db, own):
    await _seed_user(db, "u-member", prefs={_EVENT: ["email"]}, nfilter=own)
    project = Project(
        id="p", name="p", members=[ProjectMember(user_id="u-member")], notification_filter=_CRITICAL_DEFAULT
    )
    high_actionable_with_fix = {"severity": "HIGH", "actionable": True, "has_fix": True}

    assert await _notify_views(db, project, [high_actionable_with_fix]) == {("email", "u-member@test.com")}


@pytest.mark.asyncio
async def test_an_empty_own_filter_takes_the_project_default(db):
    await _seed_user(db, "u-member", prefs={_EVENT: ["email"]}, nfilter=_EMPTY_FILTER)
    project = Project(
        id="p", name="p", members=[ProjectMember(user_id="u-member")], notification_filter=_CRITICAL_DEFAULT
    )

    assert await _notify_views(db, project, [_HIGH_VIEW]) == set()


@pytest.mark.asyncio
async def test_an_enforced_project_filter_beats_a_members_own_filter(db):
    await _seed_user(db, "u-member", nfilter={"min_severity": "LOW"})
    project = Project(
        id="p",
        name="p",
        enforce_notification_settings=True,
        enforced_notification_preferences={_EVENT: ["email"]},
        members=[ProjectMember(user_id="u-member")],
        notification_filter=_CRITICAL_DEFAULT,
    )

    assert await _notify_views(db, project, [_HIGH_VIEW]) == set()


@pytest.mark.asyncio
async def test_enforcement_without_a_project_filter_keeps_each_members_own_filter(db):
    await _seed_user(db, "u-strict", nfilter={"min_severity": "CRITICAL"})
    await _seed_user(db, "u-open")
    project = Project(
        id="p",
        name="p",
        enforce_notification_settings=True,
        enforced_notification_preferences={_EVENT: ["email"]},
        members=[ProjectMember(user_id="u-strict"), ProjectMember(user_id="u-open")],
    )

    assert await _notify_views(db, project, [_HIGH_VIEW]) == {("email", "u-open@test.com")}


@pytest.mark.asyncio
async def test_without_finding_views_the_project_default_is_ignored(db):
    await _seed_user(db, "u-member", prefs={_EVENT: ["email"]})
    project = Project(
        id="p", name="p", members=[ProjectMember(user_id="u-member")], notification_filter=_CRITICAL_DEFAULT
    )

    assert await _notify(db, project) == {("email", "u-member@test.com")}


@pytest.mark.asyncio
async def test_a_slack_member_id_written_with_an_at_sign_still_reaches_the_member(db):
    await _seed_user(db, "u-member", prefs={_EVENT: ["slack"]}, slack="@U0123ABCD")

    assert await _notify(db, Project(id="p", name="p", members=[ProjectMember(user_id="u-member")])) == {
        ("slack", "U0123ABCD")
    }
