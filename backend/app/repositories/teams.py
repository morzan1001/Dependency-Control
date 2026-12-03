import re
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any, NamedTuple

from motor.motor_asyncio import AsyncIOMotorDatabase
from pymongo.collation import Collation
from pymongo.errors import DuplicateKeyError

from app.core.constants import TEAM_ROLE_ADMIN, TEAM_SOURCE_GITHUB, team_binding_key
from app.models.team import Team

_USER_ID = "user_id"
_MEMBERS = "members"
_MEMBERS_USER_ID = f"{_MEMBERS}.{_USER_ID}"
_MEMBERS_SOURCE = f"{_MEMBERS}.source"
_BINDINGS = "bindings"
BINDING_KEY_PATH = f"{_BINDINGS}.key"
_BINDING_INSTANCE = f"{_BINDINGS}.instance_id"
# The identifier the array filters address one binding by; the update path has to name the same one.
_ENTRY = "entry"


def _not_the_last_admin(user_id: str) -> dict[str, Any]:
    """Match unless ``user_id`` is the only admin; the write checks it, so two admins cannot both leave."""
    return {
        "$or": [
            {_MEMBERS: {"$elemMatch": {_USER_ID: user_id, "role": {"$ne": TEAM_ROLE_ADMIN}}}},
            {_MEMBERS: {"$elemMatch": {_USER_ID: {"$ne": user_id}, "role": TEAM_ROLE_ADMIN}}},
        ]
    }


class MemberSubset(NamedTuple):
    """The members one sync resolved, and the provenance tag bounding the entries it may replace."""

    source: str
    members: list[dict[str, Any]]


def _subset_members(subset: MemberSubset) -> dict[str, Any]:
    """Server-side swap of the ``subset.source`` entries: a concurrent add survives and a hand-added member wins."""
    kept = {
        "$filter": {
            "input": {"$ifNull": [f"${_MEMBERS}", []]},
            "as": "member",
            "cond": {"$ne": ["$$member.source", subset.source]},
        }
    }
    kept_ids = {"$map": {"input": "$$kept", "as": "member", "in": f"$$member.{_USER_ID}"}}
    added = {
        "$filter": {
            "input": {"$literal": subset.members},
            "as": "resolved",
            "cond": {"$not": [{"$in": [f"$$resolved.{_USER_ID}", kept_ids]}]},
        }
    }
    return {"$let": {"vars": {"kept": kept}, "in": {"$concatArrays": ["$$kept", added]}}}


def _detach_instance(instance_id: str, source: str) -> dict[str, Any]:
    """Pull the instance's bindings and the members any of its syncs added; GitHub member sources carry the
    binding key (``<source>:<external_id>``), so match the instance source and that prefix."""
    return {
        "$pull": {
            _BINDINGS: {"instance_id": instance_id},
            _MEMBERS: {"source": {"$regex": f"^{re.escape(source)}(:|$)"}},
        },
        "$set": {"updated_at": datetime.now(timezone.utc)},
    }


def _detach_binding(key: str, member_source: str) -> dict[str, Any]:
    """Pull one binding by its key and the members that binding's sync added."""
    return {
        "$pull": {_BINDINGS: {"key": key}, _MEMBERS: {"source": member_source}},
        "$set": {"updated_at": datetime.now(timezone.utc)},
    }


def _binding_restamp_stage(key: str, binding_fields: dict[str, Any]) -> dict[str, Any]:
    """Restamp the entry holding ``key`` as a ``$map``: array filters cannot join the member subset's pipeline."""
    return {
        "$set": {
            _BINDINGS: {
                "$map": {
                    "input": {"$ifNull": [f"${_BINDINGS}", []]},
                    "as": _ENTRY,
                    "in": {
                        "$cond": [
                            {"$eq": [f"$${_ENTRY}.key", key]},
                            {"$mergeObjects": [f"$${_ENTRY}", binding_fields]},
                            f"$${_ENTRY}",
                        ]
                    },
                }
            }
        }
    }


class TeamRepository:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.db = db
        self.collection = db.teams

    async def get_by_id(self, team_id: str) -> Team | None:
        data = await self.collection.find_one({"_id": team_id})
        if data:
            return Team(**data)
        return None

    async def get_raw_by_id(self, team_id: str) -> dict[str, Any] | None:
        return await self.collection.find_one({"_id": team_id})

    async def get_raw_by_binding_key(self, key: str) -> dict[str, Any] | None:
        """The team holding one binding; checked here too, since the unique index build can be skipped."""
        return await self.collection.find_one({BINDING_KEY_PATH: key})

    async def get_raw_by_binding(self, provider: str, instance_id: str, external_id: int) -> dict[str, Any] | None:
        return await self.get_raw_by_binding_key(team_binding_key(provider, instance_id, external_id))

    async def _push_binding_if_instance_free(self, team_id: str, binding: dict[str, Any]) -> bool:
        # In the filter, since a multikey unique index cannot refuse two bindings of one instance on one team.
        result = await self.collection.update_one(
            {"_id": team_id, _BINDING_INSTANCE: {"$ne": binding["instance_id"]}},
            {"$push": {_BINDINGS: binding}, "$set": {"updated_at": datetime.now(timezone.utc)}},
        )
        return bool(result.matched_count)

    async def replace_binding_for_instance(self, team_id: str, binding: dict[str, Any]) -> None:
        """Set the team's binding for one instance; append and replace are each atomic, so nothing is doubled."""
        if await self._push_binding_if_instance_free(team_id, binding):
            return
        await self.collection.update_one(
            {"_id": team_id},
            {
                "$set": {f"{_BINDINGS}.$[{_ENTRY}]": binding, "updated_at": datetime.now(timezone.utc)},
            },
            array_filters=[{f"{_ENTRY}.instance_id": binding["instance_id"]}],
        )

    async def _push_binding_if_key_free(self, team_id: str, binding: dict[str, Any]) -> bool:
        # Keyed by the binding, not the instance, so a team may hold several GitHub bindings on one instance.
        result = await self.collection.update_one(
            {"_id": team_id, BINDING_KEY_PATH: {"$ne": binding["key"]}},
            {"$push": {_BINDINGS: binding}, "$set": {"updated_at": datetime.now(timezone.utc)}},
        )
        return bool(result.matched_count)

    async def add_github_binding(self, team_id: str, binding: dict[str, Any]) -> None:
        """Add a GitHub binding or update it in place; other bindings of the same instance are left intact."""
        if await self._push_binding_if_key_free(team_id, binding):
            return
        await self.collection.update_one(
            {"_id": team_id},
            {"$set": {f"{_BINDINGS}.$[{_ENTRY}]": binding, "updated_at": datetime.now(timezone.utc)}},
            array_filters=[{f"{_ENTRY}.key": binding["key"]}],
        )

    async def remove_binding_for_instance(self, team_id: str, instance_id: str, source: str) -> bool:
        result = await self.collection.update_one(
            {"_id": team_id, _BINDING_INSTANCE: instance_id}, _detach_instance(instance_id, source)
        )
        return bool(result.matched_count)

    async def remove_binding_by_key(self, team_id: str, key: str, member_source: str) -> bool:
        result = await self.collection.update_one(
            {"_id": team_id, BINDING_KEY_PATH: key}, _detach_binding(key, member_source)
        )
        return bool(result.matched_count)

    async def remove_instance(self, instance_id: str, source: str) -> int:
        result = await self.collection.update_many(
            {"$or": [{_BINDING_INSTANCE: instance_id}, {_MEMBERS_SOURCE: source}]},
            _detach_instance(instance_id, source),
        )
        return result.modified_count

    async def update_with_binding(
        self,
        team_id: str,
        update_data: dict[str, Any],
        key: str,
        binding_fields: dict[str, Any],
        member_subset: MemberSubset | None = None,
    ) -> None:
        now = datetime.now(timezone.utc)
        if member_subset is not None:
            members = _subset_members(member_subset)
            query: dict[str, Any] = {"_id": team_id}
            if not update_data and not binding_fields:
                # As sets, since each sync appends last: an unchanged subset must not rewrite the team on every ingest.
                query["$expr"] = {"$not": [{"$setEquals": [members, {"$ifNull": [f"${_MEMBERS}", []]}]}]}
            stages: list[dict[str, Any]] = [{"$set": {_MEMBERS: members}}]
            if binding_fields:
                stages.append(_binding_restamp_stage(key, binding_fields))
            stages.append({"$set": {**update_data, "updated_at": now}})
            await self.collection.update_one(query, stages)
            return

        updates = {
            **update_data,
            "updated_at": now,
            **{f"{_BINDINGS}.$[{_ENTRY}].{name}": v for name, v in binding_fields.items()},
        }
        await self.collection.update_one(
            {"_id": team_id},
            {"$set": updates},
            # An unused identifier is an error, so it is only declared when the update names it.
            array_filters=[{f"{_ENTRY}.key": key}] if binding_fields else None,
        )

    async def find_raw_by_github_org(self, github_instance_id: str, github_org: str) -> list[dict[str, Any]]:
        """Every team bound to one organisation of one instance, where team numbers are unique."""
        cursor = self.collection.find(
            {
                _BINDINGS: {
                    "$elemMatch": {
                        "provider": TEAM_SOURCE_GITHUB,
                        "instance_id": github_instance_id,
                        # Organisation names are case-insensitive, and a binding keeps the case it was stored in.
                        "org": {"$regex": f"^{re.escape(github_org)}$", "$options": "i"},
                    }
                }
            },
            {"name": 1, _BINDINGS: 1},
        )
        return await cursor.to_list(None)

    async def create(self, team: Team) -> Team:
        await self.collection.insert_one(team.model_dump(by_alias=True))
        return team

    async def create_bound(self, team: Team) -> dict[str, Any] | None:
        """The team as stored: this one, or the one a concurrent sync created for the same binding first."""
        document = team.model_dump(by_alias=True)
        try:
            await self.collection.insert_one(document)
        except DuplicateKeyError:
            return await self.get_raw_by_binding_key(team.bindings[0].key)
        return document

    async def update(self, team_id: str, update_data: dict[str, Any]) -> Team | None:
        await self.collection.update_one(
            {"_id": team_id}, {"$set": {**update_data, "updated_at": datetime.now(timezone.utc)}}
        )
        return await self.get_by_id(team_id)

    async def delete(self, team_id: str) -> bool:
        result = await self.collection.delete_one({"_id": team_id})
        return result.deleted_count > 0

    async def count(self, query: dict[str, Any] | None = None) -> int:
        return await self.collection.count_documents(query or {})

    async def find_ids(self, query: dict[str, Any]) -> list[str]:
        return [str(doc["_id"]) async for doc in self.collection.find(query, {"_id": 1})]

    async def names_by_ids(self, team_ids: Iterable[str]) -> dict[str, str]:
        """Only teams that exist; an unnamed one maps to "", which team_refs tells apart from a gone one."""
        wanted = list(set(team_ids))
        if not wanted:
            return {}
        cursor = self.collection.find({"_id": {"$in": wanted}}, {"name": 1})
        return {str(doc["_id"]): doc.get("name", "") async for doc in cursor}

    async def members_by_team(self, team_ids: list[str]) -> dict[str, list[dict[str, Any]]]:
        if not team_ids:
            return {}
        cursor = self.collection.find({"_id": {"$in": list(team_ids)}}, {"members.user_id": 1, "members.role": 1})
        return {str(doc["_id"]): doc.get(_MEMBERS) or [] async for doc in cursor}

    async def add_member(self, team_id: str, member_data: dict[str, Any]) -> bool:
        """False when the user is already a member; the filter decides, not an earlier read."""
        result = await self.collection.update_one(
            {"_id": team_id, _MEMBERS_USER_ID: {"$ne": member_data[_USER_ID]}},
            {"$push": {"members": member_data}, "$set": {"updated_at": datetime.now(timezone.utc)}},
        )
        return bool(result.matched_count)

    async def remove_member(self, team_id: str, user_id: str) -> bool:
        result = await self.collection.update_one(
            {"_id": team_id, **_not_the_last_admin(user_id)},
            {"$pull": {"members": {_USER_ID: user_id}}, "$set": {"updated_at": datetime.now(timezone.utc)}},
        )
        return bool(result.matched_count)

    async def remove_user_from_all(self, user_id: str) -> None:
        await self.collection.update_many(
            {_MEMBERS_USER_ID: user_id},
            {"$pull": {_MEMBERS: {_USER_ID: user_id}}, "$set": {"updated_at": datetime.now(timezone.utc)}},
        )

    async def update_member_role(self, team_id: str, user_id: str, role: str) -> bool:
        query: dict[str, Any] = {"_id": team_id}
        if role != TEAM_ROLE_ADMIN:
            query.update(_not_the_last_admin(user_id))
        # Address the member by identity: a concurrent $pull shifts array indices under a positional write.
        result = await self.collection.update_one(
            query,
            {"$set": {"members.$[m].role": role, "updated_at": datetime.now(timezone.utc)}},
            array_filters=[{f"m.{_USER_ID}": user_id}],
        )
        return bool(result.matched_count)

    async def find_many_raw(
        self,
        query: dict[str, Any],
        sort_by: str = "name",
        sort_order: int = 1,
        collation: Collation | None = None,
    ) -> list[dict[str, Any]]:
        return await self.collection.find(query, collation=collation).sort(sort_by, sort_order).to_list(None)
