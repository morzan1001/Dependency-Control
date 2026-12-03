import pytest

from app.models.team import GitHubTeamBinding, Team, TeamMember
from app.repositories.teams import TeamRepository
from app.services.github import GitHubService, _HolderBinding
from app.services.gitlab import GitLabService
from tests.mocks.fake_mongo import FakeDatabase
from tests.mocks.github import make_github_instance
from tests.mocks.gitlab import make_gitlab_instance


def _github(instance_id: str = "gh-1") -> GitHubService:
    return GitHubService(make_github_instance(id=instance_id, access_token="ghp-x", sync_teams=True))


def test_member_entry_source_github_is_binding_scoped():
    service = _github("gh-1")
    assert service.member_entry_source(7) == f"{service.member_source}:7"
    assert service.member_entry_source(7) == "github:gh-1:7"


def test_member_entry_source_gitlab_stays_instance_scoped():
    service = GitLabService(make_gitlab_instance(id="gl-1", access_token="glpat-x"))
    assert service.member_entry_source(7) == service.member_source
    assert ":7" not in service.member_entry_source(7)


def test_ownership_source_property_unchanged():
    assert _github("gh-1").member_source == "github:gh-1"


@pytest.mark.asyncio
async def test_refresh_writes_binding_scoped_member_source_and_keeps_other_binding():
    db = FakeDatabase()
    repo = TeamRepository(db)
    await repo.create(
        Team(
            id="t-sparks",
            name="Sparks",
            bindings=[
                GitHubTeamBinding(instance_id="gh-1", org="ecom", external_id=7, slug="team-sparks"),
                GitHubTeamBinding(instance_id="gh-1", org="content", external_id=9, slug="team-sparks"),
            ],
            members=[TeamMember(user_id="u-content", source="github:gh-1:9")],
        )
    )
    service = _github("gh-1")
    team = await repo.get_raw_by_id("t-sparks")
    holder = _HolderBinding(7, "team-sparks", team)
    await service._refresh_team(repo, "ecom", holder, team, [TeamMember(user_id="u-ecom", source="github:gh-1")])

    stored = await repo.get_raw_by_id("t-sparks")
    by_id = {m["user_id"]: m for m in stored["members"]}
    assert by_id["u-ecom"]["source"] == "github:gh-1:7"
    assert by_id["u-content"]["source"] == "github:gh-1:9"
