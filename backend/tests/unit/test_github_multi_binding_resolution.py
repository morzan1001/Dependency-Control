import pytest

from app.models.team import GitHubTeamBinding, Team, TeamMember
from app.repositories.teams import TeamRepository
from app.services.github import GitHubService, _HolderBinding
from tests.mocks.fake_mongo import FakeDatabase
from tests.mocks.github import make_github_instance


def _service(instance_id: str = "gh-1") -> GitHubService:
    return GitHubService(make_github_instance(id=instance_id, access_token="ghp-x", sync_teams=True))


def _sparks_two_orgs() -> dict:
    return Team(
        id="t-sparks",
        name="Sparks",
        bindings=[
            GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=13317013, slug="team-sparks"),
            GitHubTeamBinding(instance_id="gh-1", org="content", external_id=3995205, slug="team-sparks"),
        ],
    ).model_dump(by_alias=True)


def test_repo_resolves_team_via_its_org_binding_not_the_other_org():
    service = _service()
    team = _sparks_two_orgs()
    addressed = service._address_bound_teams(
        "content", "repo", [team], {3995205: "team-sparks"}, [3995205], set()
    )
    assert [(h.team_id, h.slug) for h in addressed] == [(3995205, "team-sparks")]


def test_two_same_org_bindings_both_resolve():
    service = _service()
    team = Team(
        id="t",
        name="T",
        bindings=[
            GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=1, slug="a"),
            GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=2, slug="b"),
        ],
    ).model_dump(by_alias=True)
    addressed = service._address_bound_teams("ecom", "repo", [team], {1: "a", 2: "b"}, [1, 2], set())
    assert sorted(h.team_id for h in addressed) == [1, 2]


@pytest.mark.asyncio
async def test_refresh_updates_only_the_synced_binding():
    db = FakeDatabase()
    repo = TeamRepository(db)
    await repo.create(
        Team(
            id="t-sparks",
            name="Sparks",
            bindings=[
                GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=13317013, slug="team-sparks"),
                GitHubTeamBinding(instance_id="gh-1", org="content", external_id=3995205, slug="old-content-slug"),
            ],
        )
    )
    service = _service()
    team = await repo.get_raw_by_id("t-sparks")
    holder = _HolderBinding(3995205, "team-sparks", team)
    await service._refresh_team(repo, "content", holder, team, None)

    stored = await repo.get_raw_by_id("t-sparks")
    by_ext = {b["external_id"]: b for b in stored["bindings"]}
    assert by_ext[3995205]["slug"] == "team-sparks"
    assert by_ext[13317013]["slug"] == "team-sparks"
