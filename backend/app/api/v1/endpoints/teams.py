import logging
import re
from typing import Annotated, Any

from fastapi import Depends, HTTPException, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from pymongo.errors import DuplicateKeyError

from app.api import deps
from app.api.deps import CurrentUserDep, DatabaseDep
from app.api.router import CustomAPIRouter
from app.api.v1.helpers.responses import (
    RESP_AUTH,
    RESP_AUTH_400_404,
    RESP_AUTH_400_404_409,
    RESP_AUTH_400_404_409_502,
    RESP_AUTH_404,
)
from app.api.v1.helpers.sorting import CASE_INSENSITIVE, SortOrderQuery, parse_sort_direction
from app.api.v1.helpers.teams import (
    check_team_access,
    enrich_teams_with_usernames,
    fetch_and_enrich_team,
    get_team_with_access,
    mark_sync_owned_members,
    syncing_sources,
    visible_teams_filter,
)
from app.api.v1.helpers.vcs_instances import get_or_404, refused_listing
from app.core.constants import TEAM_ROLE_ADMIN, TEAM_SOURCE_GITHUB, team_binding_key, team_member_source, team_source
from app.core.log_utils import sanitize_for_log
from app.core.permissions import Permissions
from app.models.team import GitHubTeamBinding, GitLabGroupBinding, Team, TeamMember, binding_of
from app.models.user import User
from app.repositories.base import and_filters
from app.repositories.github_instances import GitHubInstanceRepository
from app.repositories.gitlab_instances import GitLabInstanceRepository
from app.repositories.projects import ProjectRepository, remove_team_ops
from app.repositories.teams import TeamRepository
from app.repositories.users import UserRepository
from app.repositories.webhooks import WebhookRepository
from app.schemas.team import (
    TeamBindingRequest,
    TeamCreate,
    TeamGitHubBindingRequest,
    TeamGitLabBindingRequest,
    TeamMemberAdd,
    TeamMemberUpdate,
    TeamResponse,
    TeamUpdate,
)
from app.services.github import GitHubService, build_team_slug_map
from app.services.gitlab import GitLabService, group_full_path

logger = logging.getLogger(__name__)

router = CustomAPIRouter()

_MSG_ALREADY_IN_TEAM = "User already in team"
_MSG_LAST_ADMIN = "Cannot remove the last admin. Add another admin first."
_MSG_LAST_ADMIN_DEMOTE = "Cannot demote the last admin. Add another admin first."
_MSG_TEAM_NOT_FOUND = "Team not found"
_MSG_NO_VERIFIED_USER = "No user has verified this email address"


@router.post("/", response_model=TeamResponse, status_code=status.HTTP_201_CREATED, responses=RESP_AUTH)
async def create_team(
    team_in: TeamCreate,
    current_user: Annotated[User, Depends(deps.PermissionChecker(Permissions.TEAM_CREATE))],
    db: DatabaseDep,
) -> dict[str, Any]:
    """Create a new team. The creator becomes an admin."""
    team_repo = TeamRepository(db)

    team = Team(
        name=team_in.name,
        description=team_in.description,
        members=[TeamMember(user_id=str(current_user.id), role=TEAM_ROLE_ADMIN)],
    )

    await team_repo.create(team)

    team_dict = team.model_dump()
    team_dict["members"][0]["username"] = current_user.username

    return team_dict


@router.get("/", response_model=list[TeamResponse], responses=RESP_AUTH)
async def read_teams(
    current_user: CurrentUserDep,
    db: DatabaseDep,
    search: str | None = None,
    sort_by: str = "name",
    sort_order: SortOrderQuery = "asc",
) -> list[dict[str, Any]]:
    """List teams."""
    team_repo = TeamRepository(db)

    visible = visible_teams_filter(current_user)
    if visible is None:
        raise HTTPException(status_code=403, detail="Not enough permissions")
    search_query = {"name": {"$regex": re.escape(search), "$options": "i"}} if search else {}
    final_query = and_filters(search_query, visible)

    teams = await team_repo.find_many_raw(
        final_query, sort_by, parse_sort_direction(sort_order), collation=CASE_INSENSITIVE
    )
    await enrich_teams_with_usernames(teams, db)
    await mark_sync_owned_members(teams, db)
    return teams


@router.get("/{team_id}", response_model=TeamResponse, responses=RESP_AUTH_404)
async def read_team(
    team_id: str,
    current_user: CurrentUserDep,
    db: DatabaseDep,
) -> TeamResponse:
    """Get team details."""
    await check_team_access(team_id, current_user, db)
    return await fetch_and_enrich_team(team_id, db)


@router.put("/{team_id}", responses=RESP_AUTH_404)
async def update_team(
    team_id: str,
    team_in: TeamUpdate,
    current_user: CurrentUserDep,
    db: DatabaseDep,
) -> TeamResponse:
    """Update team details. Requires 'admin' role."""
    await get_team_with_access(team_id, current_user, db)

    team_repo = TeamRepository(db)

    await team_repo.update(team_id, team_in.model_dump(exclude_unset=True))

    return await fetch_and_enrich_team(team_id, db)


@router.delete("/{team_id}", status_code=status.HTTP_204_NO_CONTENT, responses=RESP_AUTH_404)
async def delete_team(
    team_id: str,
    current_user: CurrentUserDep,
    db: DatabaseDep,
) -> None:
    """Delete a team (admin role); unassigns it from projects and removes team webhooks."""
    await get_team_with_access(team_id, current_user, db, global_permission=Permissions.TEAM_DELETE)

    safe_team_id = sanitize_for_log(team_id)

    updated_count = await ProjectRepository(db).update_many_raw({"team_ids": team_id}, remove_team_ops(team_id))
    if updated_count > 0:
        logger.info("Team %s deleted: unassigned from %d project(s)", safe_team_id, updated_count)

    removed_webhooks = await WebhookRepository(db).delete_many({"team_id": team_id})
    if removed_webhooks > 0:
        logger.info("Team %s deleted: removed %d webhook(s)", safe_team_id, removed_webhooks)

    await TeamRepository(db).delete(team_id)


async def _github_binding(request: TeamGitHubBindingRequest, db: AsyncIOMotorDatabase) -> GitHubTeamBinding:
    """Reading the organisation's slug also proves the team number exists."""
    instance = await get_or_404(GitHubInstanceRepository(db), request.instance_id, "GitHub")

    github_service = GitHubService(instance)
    org_teams = await github_service.get_org_teams(request.org)
    if org_teams is None:
        raise await refused_listing(
            github_service,
            f"the teams of organisation '{request.org}' on instance '{instance.name}'",
            "The token needs read:org there.",
        )

    slug = build_team_slug_map(org_teams).get(request.external_id)
    if slug is None:
        raise HTTPException(
            status_code=400,
            detail=(
                f"GitHub organisation '{request.org}' has no team with id {request.external_id} "
                f"that instance '{instance.name}' can see"
            ),
        )
    return GitHubTeamBinding(
        instance_id=request.instance_id, org=request.org, external_id=request.external_id, slug=slug
    )


async def _gitlab_binding(request: TeamGitLabBindingRequest, db: AsyncIOMotorDatabase) -> GitLabGroupBinding:
    """Reading the instance's full path also proves the group number exists."""
    instance = await get_or_404(GitLabInstanceRepository(db), request.instance_id, "GitLab")

    lookup = await GitLabService(instance).get_group(request.external_id)
    if not lookup.reachable:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=(
                f"Could not read group {request.external_id} from instance '{instance.name}'. "
                f"It needs an access token that can read it."
            ),
        )
    if lookup.group is None:
        raise HTTPException(
            status_code=400,
            detail=f"GitLab instance '{instance.name}' has no group with id {request.external_id} that it can see",
        )
    path = group_full_path(lookup.group, str(request.external_id))
    return GitLabGroupBinding(instance_id=request.instance_id, external_id=request.external_id, path=path)


def _binding_conflict(binding: GitHubTeamBinding | GitLabGroupBinding) -> str:
    if isinstance(binding, GitHubTeamBinding):
        return f"GitHub team {binding.external_id} of '{binding.org}'"
    return f"GitLab group {binding.external_id}"


async def _reject_taken_binding(
    team_repo: TeamRepository, team_id: str, binding: GitHubTeamBinding | GitLabGroupBinding
) -> None:
    """Two teams bound to one group would make the project's owner ambiguous."""
    holder = await team_repo.get_raw_by_binding_key(binding.key)
    if holder is not None and str(holder["_id"]) != team_id:
        raise HTTPException(
            status_code=409,
            detail=f"Team '{holder.get('name')}' is already bound to {_binding_conflict(binding)}",
        )


@router.put("/{team_id}/bindings", responses=RESP_AUTH_400_404_409_502)
async def set_team_binding(
    team_id: str,
    binding_in: TeamBindingRequest,
    current_user: deps.SystemManagerDep,
    db: DatabaseDep,
) -> TeamResponse:
    """Bind a team to a group on one instance; system:manage, as a binding decides which projects land in the team."""
    team_repo = TeamRepository(db)
    if not await team_repo.get_raw_by_id(team_id):
        raise HTTPException(status_code=404, detail=_MSG_TEAM_NOT_FOUND)

    binding = (
        await _github_binding(binding_in, db)
        if isinstance(binding_in, TeamGitHubBindingRequest)
        else await _gitlab_binding(binding_in, db)
    )
    await _reject_taken_binding(team_repo, team_id, binding)

    try:
        if isinstance(binding, GitHubTeamBinding):
            # Additive: a team may hold several GitHub bindings on one instance (different teams/orgs).
            await team_repo.add_github_binding(team_id, binding.model_dump())
        else:
            await team_repo.replace_binding_for_instance(team_id, binding.model_dump())
    except DuplicateKeyError as exc:
        # The unique index caught a binding written between the check above and this write.
        raise HTTPException(
            status_code=409,
            detail=f"Another team was just bound to {_binding_conflict(binding)}",
        ) from exc

    logger.info(
        "Team %s bound to %s on instance %s by %s",
        sanitize_for_log(team_id),
        _binding_conflict(binding),
        binding.instance_id,
        current_user.username,
    )
    return await fetch_and_enrich_team(team_id, db)


@router.delete("/{team_id}/bindings/{instance_id}", responses=RESP_AUTH_404)
async def clear_team_binding(
    team_id: str,
    instance_id: str,
    current_user: deps.SystemManagerDep,
    db: DatabaseDep,
) -> TeamResponse:
    """Remove the team's binding for one instance and the members that sync added; the team keeps its projects."""
    team_repo = TeamRepository(db)
    team = await team_repo.get_raw_by_id(team_id)
    if not team:
        raise HTTPException(status_code=404, detail=_MSG_TEAM_NOT_FOUND)

    binding = binding_of(team, instance_id)
    if binding is None or not await team_repo.remove_binding_for_instance(
        team_id, instance_id, team_source(binding["provider"], instance_id)
    ):
        raise HTTPException(status_code=404, detail=f"This team holds no binding for instance {instance_id}")

    logger.info(
        "Binding for instance %s removed from team %s by %s",
        sanitize_for_log(instance_id),
        sanitize_for_log(team_id),
        current_user.username,
    )
    return await fetch_and_enrich_team(team_id, db)


@router.delete("/{team_id}/bindings/{instance_id}/{external_id}", responses=RESP_AUTH_404)
async def clear_team_github_binding(
    team_id: str,
    instance_id: str,
    external_id: int,
    current_user: deps.SystemManagerDep,
    db: DatabaseDep,
) -> TeamResponse:
    """Remove one GitHub binding of a team and the members it synced; the team keeps its other bindings and projects."""
    team_repo = TeamRepository(db)
    if not await team_repo.get_raw_by_id(team_id):
        raise HTTPException(status_code=404, detail=_MSG_TEAM_NOT_FOUND)

    key = team_binding_key(TEAM_SOURCE_GITHUB, instance_id, external_id)
    if not await team_repo.remove_binding_by_key(
        team_id, key, team_member_source(TEAM_SOURCE_GITHUB, instance_id, external_id)
    ):
        raise HTTPException(status_code=404, detail=f"This team holds no GitHub binding {key}")

    logger.info(
        "GitHub binding %s removed from team %s by %s",
        sanitize_for_log(key),
        sanitize_for_log(team_id),
        current_user.username,
    )
    return await fetch_and_enrich_team(team_id, db)


@router.post("/{team_id}/members", responses=RESP_AUTH_400_404)
async def add_team_member(
    team_id: str,
    member_in: TeamMemberAdd,
    current_user: CurrentUserDep,
    db: DatabaseDep,
) -> TeamResponse:
    """Add a member to the team. Requires 'admin' role."""
    team_repo = TeamRepository(db)
    user_repo = UserRepository(db)

    await get_team_with_access(team_id, current_user, db)

    user_to_add = await user_repo.get_raw_by_verified_email(member_in.email)
    if not user_to_add:
        raise HTTPException(status_code=404, detail=_MSG_NO_VERIFIED_USER)

    new_member = TeamMember(user_id=str(user_to_add["_id"]), role=member_in.role)

    if not await team_repo.add_member(team_id, new_member.model_dump()):
        raise HTTPException(status_code=400, detail=_MSG_ALREADY_IN_TEAM)

    return await fetch_and_enrich_team(team_id, db)


async def _ensure_hand_editable_member(team: Team, user_id: str, db: AsyncIOMotorDatabase) -> None:
    """An entry a live sync owns is refused, as its next ingest would restore it."""
    member = next((m for m in team.members if m.user_id == user_id), None)
    if member is None:
        raise HTTPException(status_code=404, detail="User not in team")
    binding = next(
        (b for b in team.bindings if team_member_source(b.provider, b.instance_id, b.external_id) == member.source),
        None,
    )
    if binding is not None and await syncing_sources([(binding.provider, binding.instance_id)], db):
        raise HTTPException(
            status_code=409,
            detail=f"This member is synced from {_binding_conflict(binding)}; change their membership there",
        )


@router.put("/{team_id}/members/{user_id}", responses=RESP_AUTH_400_404_409)
async def update_team_member(
    team_id: str,
    user_id: str,
    member_in: TeamMemberUpdate,
    current_user: CurrentUserDep,
    db: DatabaseDep,
) -> TeamResponse:
    """Update a member's role. Requires 'admin' role."""
    team = await get_team_with_access(team_id, current_user, db)
    await _ensure_hand_editable_member(team, user_id, db)

    if not await TeamRepository(db).update_member_role(team_id, user_id, member_in.role):
        raise HTTPException(status_code=400, detail=_MSG_LAST_ADMIN_DEMOTE)

    return await fetch_and_enrich_team(team_id, db)


@router.delete("/{team_id}/members/{user_id}", responses=RESP_AUTH_400_404_409)
async def remove_team_member(
    team_id: str,
    user_id: str,
    current_user: CurrentUserDep,
    db: DatabaseDep,
) -> TeamResponse:
    """Remove a member from the team. Requires 'admin' role."""
    team = await get_team_with_access(team_id, current_user, db)
    await _ensure_hand_editable_member(team, user_id, db)

    if not await TeamRepository(db).remove_member(team_id, user_id):
        raise HTTPException(status_code=400, detail=_MSG_LAST_ADMIN)

    return await fetch_and_enrich_team(team_id, db)
