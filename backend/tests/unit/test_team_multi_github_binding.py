import pytest

from app.models.team import GitHubTeamBinding, Team, TeamMember, github_bindings_for
from app.repositories.teams import TeamRepository
from tests.mocks.fake_mongo import FakeDatabase


def _team_with_two_github_bindings() -> dict:
    return Team(
        id="t-sparks",
        name="Sparks",
        bindings=[
            GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=13317013, slug="team-sparks"),
            GitHubTeamBinding(instance_id="gh-1", org="content", external_id=3995205, slug="team-sparks"),
        ],
    ).model_dump(by_alias=True)


def test_github_bindings_for_returns_all_of_one_org_case_insensitively():
    team = Team(
        id="t",
        name="T",
        bindings=[
            GitHubTeamBinding(instance_id="gh-1", org="acme", external_id=1),
            GitHubTeamBinding(instance_id="gh-1", org="acme", external_id=2),
            GitHubTeamBinding(instance_id="gh-1", org="other", external_id=3),
            GitHubTeamBinding(instance_id="gh-2", org="acme", external_id=4),
        ],
    ).model_dump(by_alias=True)
    assert {b["external_id"] for b in github_bindings_for(team, "gh-1", "acme")} == {1, 2}
    assert {b["external_id"] for b in github_bindings_for(team, "gh-1", "ACME")} == {1, 2}
    assert [b["external_id"] for b in github_bindings_for(team, "gh-1", "other")] == [3]
    assert github_bindings_for(team, "gh-1", "nope") == []


@pytest.mark.asyncio
async def test_add_github_binding_appends_second_on_same_instance():
    db = FakeDatabase()
    repo = TeamRepository(db)
    await repo.create(
        Team(
            id="t-sparks",
            name="Sparks",
            bindings=[GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=13317013, slug="team-sparks")],
        )
    )
    await repo.add_github_binding(
        "t-sparks",
        GitHubTeamBinding(instance_id="gh-1", org="content", external_id=3995205, slug="team-sparks").model_dump(),
    )
    stored = await repo.get_raw_by_id("t-sparks")
    assert sorted(b["key"] for b in stored["bindings"]) == ["github:gh-1:13317013", "github:gh-1:3995205"]


@pytest.mark.asyncio
async def test_add_github_binding_updates_in_place_without_duplicate():
    db = FakeDatabase()
    repo = TeamRepository(db)
    await repo.create(
        Team(id="t", name="T", bindings=[GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=42, slug="old")])
    )
    await repo.add_github_binding(
        "t", GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=42, slug="new").model_dump()
    )
    stored = await repo.get_raw_by_id("t")
    assert [b["key"] for b in stored["bindings"]] == ["github:gh-1:42"]
    assert stored["bindings"][0]["slug"] == "new"


@pytest.mark.asyncio
async def test_remove_binding_by_key_leaves_siblings_and_their_members():
    db = FakeDatabase()
    repo = TeamRepository(db)
    await repo.create(
        Team(
            id="t",
            name="T",
            bindings=[
                GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=1, slug="a"),
                GitHubTeamBinding(instance_id="gh-1", org="content", external_id=2, slug="b"),
            ],
            members=[
                TeamMember(user_id="u1", source="github:gh-1:1"),
                TeamMember(user_id="u2", source="github:gh-1:2"),
            ],
        )
    )
    removed = await repo.remove_binding_by_key("t", "github:gh-1:1", "github:gh-1:1")
    assert removed is True
    stored = await repo.get_raw_by_id("t")
    assert [b["key"] for b in stored["bindings"]] == ["github:gh-1:2"]
    assert [m["user_id"] for m in stored["members"]] == ["u2"]


@pytest.mark.asyncio
async def test_remove_instance_pulls_all_github_binding_members():
    db = FakeDatabase()
    repo = TeamRepository(db)
    await repo.create(
        Team(
            id="t",
            name="T",
            bindings=[
                GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=1),
                GitHubTeamBinding(instance_id="gh-1", org="content", external_id=2),
            ],
            members=[
                TeamMember(user_id="u1", source="github:gh-1:1"),
                TeamMember(user_id="u2", source="github:gh-1:2"),
                TeamMember(user_id="keep", source="manual"),
            ],
        )
    )
    await repo.remove_instance("gh-1", "github:gh-1")
    stored = await repo.get_raw_by_id("t")
    assert stored["bindings"] == []
    assert [m["user_id"] for m in stored["members"]] == ["keep"]
