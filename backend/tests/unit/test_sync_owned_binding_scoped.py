import pytest

from app.api.v1.endpoints.teams import _ensure_hand_editable_member
from app.api.v1.helpers.teams import mark_sync_owned_members
from app.models.team import GitHubTeamBinding, Team, TeamMember
from tests.mocks.fake_mongo import FakeDatabase


async def _db_with_syncing_github() -> FakeDatabase:
    db = FakeDatabase()
    await db.github_instances.insert_one({"_id": "gh-1", "sync_teams": True})
    return db


@pytest.mark.asyncio
async def test_sync_owned_true_for_binding_scoped_github_member():
    db = await _db_with_syncing_github()
    teams = [
        {
            "_id": "t",
            "bindings": [{"provider": "github", "instance_id": "gh-1", "external_id": 4711, "org": "acme"}],
            "members": [
                {"user_id": "u", "source": "github:gh-1:4711"},
                {"user_id": "m", "source": "manual"},
            ],
        }
    ]
    await mark_sync_owned_members(teams, db)
    by = {m["user_id"]: m for m in teams[0]["members"]}
    assert by["u"]["sync_owned"] is True
    assert by["m"]["sync_owned"] is False


@pytest.mark.asyncio
async def test_sync_owned_false_when_instance_does_not_sync():
    db = FakeDatabase()
    await db.github_instances.insert_one({"_id": "gh-1", "sync_teams": False})
    teams = [
        {
            "_id": "t",
            "bindings": [{"provider": "github", "instance_id": "gh-1", "external_id": 4711, "org": "acme"}],
            "members": [{"user_id": "u", "source": "github:gh-1:4711"}],
        }
    ]
    await mark_sync_owned_members(teams, db)
    assert teams[0]["members"][0]["sync_owned"] is False


@pytest.mark.asyncio
async def test_hand_edit_blocked_for_binding_scoped_sync_member():
    db = await _db_with_syncing_github()
    team = Team(
        id="t",
        name="Sparks",
        bindings=[GitHubTeamBinding(instance_id="gh-1", org="acme", external_id=4711, slug="payments")],
        members=[TeamMember(user_id="u", source="github:gh-1:4711")],
    )
    with pytest.raises(Exception) as excinfo:
        await _ensure_hand_editable_member(team, "u", db)
    assert getattr(excinfo.value, "status_code", None) == 409
