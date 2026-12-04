from unittest.mock import AsyncMock, patch

import pytest

from app.core.constants import TEAM_SOURCE_GITHUB, team_member_source
from app.models.team import GitHubTeamBinding, GitLabGroupBinding, Team, TeamMember, TeamSyncResult
from app.repositories.teams import TeamRepository
from app.services.github import GitHubService
from tests.mocks.fake_mongo import FakeDatabase
from tests.mocks.github import make_github_instance

_ORG_TEAMS = [
    {"id": 4711, "slug": "payments", "name": "Payments", "parent": None},
    {"id": 9000, "slug": "platform", "name": "Platform", "parent": None},
]

_OWN = team_member_source(TEAM_SOURCE_GITHUB, "gh-1", 4711)
_OWN_PLATFORM = team_member_source(TEAM_SOURCE_GITHUB, "gh-1", 9000)
_THEIRS = team_member_source(TEAM_SOURCE_GITHUB, "gh-2", 4711)


def _service():
    service = GitHubService(make_github_instance(id="gh-1", access_token="ghp-secret", sync_teams=True))
    service._public_emails = AsyncMock(side_effect=lambda logins: dict.fromkeys(logins, "ada@corp.com"))
    return service


def _stubbed_reads(service, holders=("payments",), repo_map=None, org_teams=None, members=None):
    org_teams = org_teams or _ORG_TEAMS
    if repo_map is None:
        repo_map = {"acme/widgets": [team["id"] for team in org_teams if team["slug"] in holders]}

    async def _check(_org, team_slug, _team_id, _repo):
        return team_slug in holders

    return (
        patch.object(service, "get_org_teams", new=AsyncMock(return_value=org_teams)),
        patch.object(service, "team_writes_to_repository", new=AsyncMock(side_effect=_check)),
        patch.object(
            service,
            "get_team_members",
            new=AsyncMock(return_value=members or [{"login": "ada", "role": "admin"}]),
        ),
        patch.object(service, "get_org_repository_map", new=AsyncMock(return_value=repo_map)),
    )


def _github(instance_id="gh-1", external_id=4711, org="acme", slug="payments") -> GitHubTeamBinding:
    return GitHubTeamBinding(instance_id=instance_id, org=org, external_id=external_id, slug=slug)


def _bound_team(binding: GitHubTeamBinding | None = None, **overrides) -> Team:
    fields: dict = {"id": "t-1", "name": "Payments Guild", "bindings": [binding or _github()], "members": []}
    fields.update(overrides)
    return Team(**fields)


async def _binding_holder(repo: TeamRepository, instance_id: str, external_id: int) -> dict:
    return await repo.get_raw_by_binding(TEAM_SOURCE_GITHUB, instance_id, external_id)


def _binding_keys(team: dict) -> list[str]:
    return sorted(binding["key"] for binding in team["bindings"])


async def _assert_the_admin_lands_in_the_bound_team(db) -> None:
    await db["users"].insert_one({"_id": "u-1", "username": "ada", "email": "ada@corp.com", "is_verified": True})
    repo = TeamRepository(db)
    await repo.create(_bound_team(_github(slug="pay-old")))
    service = _service()
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(service)

    with org_reads, check_reads, member_reads, map_reads:
        result = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    assert result == TeamSyncResult(["t-1"])
    team = await _binding_holder(repo, "gh-1", 4711)
    assert team["name"] == "Payments Guild"
    assert team["bindings"][0]["slug"] == "payments"
    assert team["members"] == [{"user_id": "u-1", "role": "admin", "source": _OWN}]


_HELD_BY_PLATFORM = {"acme/widgets": [9000]}


async def _assert_an_unbound_github_group_becomes_a_team(db) -> None:
    await db["users"].insert_one({"_id": "u-1", "username": "ada", "email": "ada@corp.com", "is_verified": True})
    repo = TeamRepository(db)
    service = _service()
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(service, holders=(), repo_map=_HELD_BY_PLATFORM)

    with org_reads, check_reads, member_reads, map_reads:
        result = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    assert await repo.count({}) == 1
    team = await _binding_holder(repo, "gh-1", 9000)
    assert result == TeamSyncResult([team["_id"]])
    assert team["name"] == "GitHub Team: acme/platform"
    assert (team["bindings"][0]["org"], team["bindings"][0]["slug"]) == ("acme", "platform")
    assert team["members"] == [{"user_id": "u-1", "role": "admin", "source": _OWN_PLATFORM}]


async def _assert_the_group_is_not_created_twice(db) -> None:
    """Once created the team is bound, so the next scan resolves it through the direct check."""
    await db["users"].insert_one({"_id": "u-1", "username": "ada", "email": "ada@corp.com", "is_verified": True})
    repo = TeamRepository(db)
    service = _service()
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(
        service, holders=("platform",), repo_map=_HELD_BY_PLATFORM
    )

    with org_reads, check_reads, member_reads, map_reads:
        first = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())
        second = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    assert await repo.count({}) == 1
    assert second == first


async def _assert_a_team_of_the_same_name_is_left_alone(db) -> None:
    """Matching by name would hand project-admin over the group's repositories to anyone who can name a team."""
    await db["users"].insert_one({"_id": "u-1", "username": "ada", "email": "ada@corp.com", "is_verified": True})
    repo = TeamRepository(db)
    await repo.create(Team(id="t-llama", name="Shangri Llama", members=[TeamMember(user_id="u-squatter")]))
    service = _service()
    org_teams = [{"id": 9000, "slug": "team-shangri-llama", "name": "team-shangri-llama", "parent": None}]
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(
        service, holders=(), repo_map=_HELD_BY_PLATFORM, org_teams=org_teams
    )

    with org_reads, check_reads, member_reads, map_reads:
        result = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    created = await _binding_holder(repo, "gh-1", 9000)
    assert created["_id"] != "t-llama"
    assert created["name"] == "GitHub Team: acme/team-shangri-llama"
    assert result == TeamSyncResult([created["_id"]])

    squatted = await repo.get_raw_by_id("t-llama")
    assert squatted["bindings"] == []
    assert squatted["members"] == [{"user_id": "u-squatter", "role": "member", "source": "manual"}]


async def _assert_a_cleared_binding_stays_cleared(db) -> None:
    """The organisation walk looks for unbound groups, so an ingest must not bind a cleared team back."""
    await db["users"].insert_one({"_id": "u-1", "username": "ada", "email": "ada@corp.com", "is_verified": True})
    repo = TeamRepository(db)
    await repo.create(Team(id="t-platform", name="Platform", bindings=[_github(external_id=9000, slug="platform")]))
    service = _service()
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(
        service, holders=("platform",), repo_map=_HELD_BY_PLATFORM
    )

    with org_reads, check_reads, member_reads, map_reads:
        owned = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())
        assert owned == TeamSyncResult(["t-platform"])
        assert await repo.remove_binding_for_instance("t-platform", "gh-1", "github:gh-1")
        result = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    assert (await repo.get_raw_by_id("t-platform"))["bindings"] == []
    created = await _binding_holder(repo, "gh-1", 9000)
    assert created["_id"] != "t-platform"
    assert result == TeamSyncResult([created["_id"]])


async def _sync_against_the_existing_team(db, existing: Team) -> tuple[TeamSyncResult, TeamRepository]:
    repo = TeamRepository(db)
    await repo.create(existing)
    service = _service()
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(service, holders=(), repo_map=_HELD_BY_PLATFORM)

    with org_reads, check_reads, member_reads, map_reads:
        return await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set()), repo


async def _assert_a_team_bound_to_another_instance_keeps_only_that_binding(db) -> None:
    """Two instances are two tenants, so a binding on one never answers for a same-named group on the other."""
    result, repo = await _sync_against_the_existing_team(
        db,
        Team(id="t-elsewhere", name="Platform", bindings=[_github(instance_id="gh-2", external_id=1234, org="other")]),
    )

    created = await _binding_holder(repo, "gh-1", 9000)
    assert created["_id"] != "t-elsewhere"
    assert result == TeamSyncResult([created["_id"]])
    assert _binding_keys(await repo.get_raw_by_id("t-elsewhere")) == ["github:gh-2:1234"]


async def _assert_a_team_this_instance_already_holds_is_not_stolen(db) -> None:
    """One sync cannot serve two groups: the second group would keep replacing the first's members."""
    result, repo = await _sync_against_the_existing_team(
        db, Team(id="t-held", name="Platform", bindings=[_github(external_id=1234, org="other")])
    )

    created = await _binding_holder(repo, "gh-1", 9000)
    assert created["name"] == "GitHub Team: acme/platform"
    assert result == TeamSyncResult([created["_id"]])

    untouched = await repo.get_raw_by_id("t-held")
    assert _binding_keys(untouched) == ["github:gh-1:1234"]


async def _assert_the_group_gets_one_team_however_many_answer_to_its_name(db) -> None:
    repo = TeamRepository(db)
    await repo.create(Team(id="t-held", name="Platform", bindings=[_github(external_id=1234, org="other")]))
    await repo.create(Team(id="t-free", name="Platform"))
    service = _service()
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(service, holders=(), repo_map=_HELD_BY_PLATFORM)

    with org_reads, check_reads, member_reads, map_reads:
        result = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    created = await _binding_holder(repo, "gh-1", 9000)
    assert result == TeamSyncResult([created["_id"]])
    assert await repo.count({}) == 3
    assert (await repo.get_raw_by_id("t-free"))["bindings"] == []
    assert _binding_keys(await repo.get_raw_by_id("t-held")) == ["github:gh-1:1234"]


async def _assert_a_team_synced_from_gitlab_gains_no_github_binding(db) -> None:
    """Binding one team on both providers is a deliberate choice an ingest must not make by reading names."""
    result, repo = await _sync_against_the_existing_team(
        db, Team(id="t-gitlab", name="Platform", bindings=[GitLabGroupBinding(instance_id="gl-1", external_id=77)])
    )

    created = await _binding_holder(repo, "gh-1", 9000)
    assert result == TeamSyncResult([created["_id"]])
    assert _binding_keys(await repo.get_raw_by_id("t-gitlab")) == ["gitlab:gl-1:77"]


async def _assert_a_second_sync_merges_into_the_bound_team(db) -> None:
    await db["users"].insert_one({"_id": "u-1", "username": "ada", "email": "ada@corp.com", "is_verified": True})
    repo = TeamRepository(db)
    await repo.create(
        _bound_team(
            members=[
                TeamMember(user_id="u-manual", role="admin", source="manual"),
                TeamMember(user_id="u-departed", role="member", source=_OWN),
                TeamMember(user_id="u-theirs", role="member", source=_THEIRS),
            ]
        )
    )
    # Same team number on another instance: the sync must not read or write across the tenant line.
    await repo.create(
        Team(
            id="t-other",
            name="Billing",
            bindings=[_github(instance_id="gh-2")],
            members=[TeamMember(user_id="u-other", role="member", source=_THEIRS)],
        )
    )
    service = _service()
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(service)

    with org_reads, check_reads, member_reads, map_reads:
        result = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    assert result == TeamSyncResult(["t-1"])
    assert await repo.count({}) == 2

    team = await _binding_holder(repo, "gh-1", 4711)
    assert team["members"] == [
        {"user_id": "u-manual", "role": "admin", "source": "manual"},
        {"user_id": "u-theirs", "role": "member", "source": _THEIRS},
        {"user_id": "u-1", "role": "admin", "source": _OWN},
    ]

    other = await _binding_holder(repo, "gh-2", 4711)
    assert other["members"] == [{"user_id": "u-other", "role": "member", "source": _THEIRS}]


async def _assert_the_last_resolvable_member_leaving_loses_the_team(db) -> None:
    await db["users"].insert_one(
        {"_id": "u-alice", "username": "alice", "email": "alice@corp.com", "is_verified": True}
    )
    repo = TeamRepository(db)
    await repo.create(
        _bound_team(
            members=[
                TeamMember(user_id="u-manual", role="admin", source="manual"),
                TeamMember(user_id="u-alice", role="admin", source=_OWN),
            ]
        )
    )
    service = _service()
    service._public_emails = AsyncMock(side_effect=lambda logins: dict.fromkeys(logins, "bob@corp.com"))
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(
        service, members=[{"login": "bob", "role": "member"}]
    )

    with org_reads, check_reads, member_reads, map_reads:
        result = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    assert result == TeamSyncResult(["t-1"])
    team = await _binding_holder(repo, "gh-1", 4711)
    assert team["members"] == [{"user_id": "u-manual", "role": "admin", "source": "manual"}]


async def _assert_the_organisation_case_does_not_decide(db) -> None:
    """The OIDC claim is lower-case; a binding stored in GitHub's own spelling must still match."""
    await db["users"].insert_one({"_id": "u-1", "username": "ada", "email": "ada@corp.com", "is_verified": True})
    repo = TeamRepository(db)
    await repo.create(_bound_team(_github(org="Acme")))
    service = _service()
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(service)

    with org_reads, check_reads, member_reads, map_reads:
        result = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    assert result == TeamSyncResult(["t-1"])
    team = await _binding_holder(repo, "gh-1", 4711)
    assert team["members"] == [{"user_id": "u-1", "role": "admin", "source": _OWN}]


async def _assert_a_renamed_organisation_brings_the_team_back_to_the_bound_path(db) -> None:
    await db["users"].insert_one({"_id": "u-1", "username": "ada", "email": "ada@corp.com", "is_verified": True})
    repo = TeamRepository(db)
    await repo.create(_bound_team(_github(org="acme-old")))
    service = _service()
    org_reads, check_reads, member_reads, map_reads = _stubbed_reads(service)

    with org_reads, check_reads, member_reads, map_reads:
        result = await service.sync_team_from_github(db, "acme/widgets", current_owner_ids=set())

    assert result == TeamSyncResult(["t-1"])
    assert [team["_id"] for team in await repo.find_raw_by_github_org("gh-1", "acme")] == ["t-1"]


@pytest.mark.asyncio
async def test_a_renamed_organisation_brings_the_team_back_to_the_bound_path():
    await _assert_a_renamed_organisation_brings_the_team_back_to_the_bound_path(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_renamed_organisation_brings_the_team_back_to_the_bound_path_on_real_mongo(db):
    await _assert_a_renamed_organisation_brings_the_team_back_to_the_bound_path(db)


@pytest.mark.asyncio
async def test_a_repository_lands_in_the_bound_team_with_its_admin():
    await _assert_the_admin_lands_in_the_bound_team(FakeDatabase())


@pytest.mark.asyncio
async def test_the_last_resolvable_member_leaving_the_github_team_leaves_the_team():
    await _assert_the_last_resolvable_member_leaving_loses_the_team(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_the_last_resolvable_member_leaving_the_github_team_leaves_the_team_on_real_mongo(db):
    await _assert_the_last_resolvable_member_leaving_loses_the_team(db)


@pytest.mark.asyncio
async def test_a_binding_stored_in_another_case_still_resolves():
    await _assert_the_organisation_case_does_not_decide(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_binding_stored_in_another_case_still_resolves_on_real_mongo(db):
    await _assert_the_organisation_case_does_not_decide(db)


@pytest.mark.asyncio
async def test_a_repository_whose_github_group_nobody_bound_gains_that_group_as_a_team():
    await _assert_an_unbound_github_group_becomes_a_team(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_repository_whose_github_group_nobody_bound_gains_that_group_as_a_team_on_real_mongo(db):
    await _assert_an_unbound_github_group_becomes_a_team(db)


@pytest.mark.asyncio
async def test_a_group_already_created_is_adopted_rather_than_created_again():
    await _assert_the_group_is_not_created_twice(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_group_already_created_is_adopted_rather_than_created_again_on_real_mongo(db):
    await _assert_the_group_is_not_created_twice(db)


@pytest.mark.asyncio
async def test_a_team_whose_name_matches_an_unbound_group_is_never_bound_to_it():
    await _assert_a_team_of_the_same_name_is_left_alone(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_team_whose_name_matches_an_unbound_group_is_never_bound_to_it_on_real_mongo(db):
    await _assert_a_team_of_the_same_name_is_left_alone(db)


@pytest.mark.asyncio
async def test_a_cleared_binding_stays_cleared_across_the_next_ingest():
    await _assert_a_cleared_binding_stays_cleared(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_cleared_binding_stays_cleared_across_the_next_ingest_on_real_mongo(db):
    await _assert_a_cleared_binding_stays_cleared(db)


@pytest.mark.asyncio
async def test_a_team_bound_to_another_instance_keeps_only_that_binding():
    await _assert_a_team_bound_to_another_instance_keeps_only_that_binding(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_team_bound_to_another_instance_keeps_only_that_binding_on_real_mongo(db):
    await _assert_a_team_bound_to_another_instance_keeps_only_that_binding(db)


@pytest.mark.asyncio
async def test_a_team_this_instance_already_holds_is_not_stolen():
    await _assert_a_team_this_instance_already_holds_is_not_stolen(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_team_this_instance_already_holds_is_not_stolen_on_real_mongo(db):
    await _assert_a_team_this_instance_already_holds_is_not_stolen(db)


@pytest.mark.asyncio
async def test_a_team_gitlab_already_syncs_gains_no_github_binding_from_an_ingest():
    await _assert_a_team_synced_from_gitlab_gains_no_github_binding(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_team_gitlab_already_syncs_gains_no_github_binding_from_an_ingest_on_real_mongo(db):
    await _assert_a_team_synced_from_gitlab_gains_no_github_binding(db)


@pytest.mark.asyncio
async def test_a_second_sync_merges_into_the_team_it_already_wrote():
    await _assert_a_second_sync_merges_into_the_bound_team(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_repository_lands_in_the_bound_team_with_its_admin_on_real_mongo(db):
    await _assert_the_admin_lands_in_the_bound_team(db)


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_a_second_sync_merges_into_the_team_it_already_wrote_on_real_mongo(db):
    await _assert_a_second_sync_merges_into_the_bound_team(db)


@pytest.mark.asyncio
async def test_the_group_gets_one_team_however_many_answer_to_its_name():
    await _assert_the_group_gets_one_team_however_many_answer_to_its_name(FakeDatabase())


@pytest.mark.live_mongo
@pytest.mark.asyncio
async def test_the_group_gets_one_team_however_many_answer_to_its_name_on_real_mongo(db):
    await _assert_the_group_gets_one_team_however_many_answer_to_its_name(db)
