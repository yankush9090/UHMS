"""Core PDP evaluation, version-fenced cache, PAP management, and event consumers for `authorization`."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from redis.exceptions import RedisError
from sqlalchemy import and_, delete, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from common.authorization import AuthorizationDecision
from common.database import DatabaseManager
from common.exceptions import (
    ConflictException,
    ForbiddenException,
    NotFoundException,
    ServiceUnavailableException,
    UnauthenticatedException,
    ValidationException,
)
from common.logging import get_correlation_id, get_logger
from common.outbox import build_outbox_record
from common.rabbitmq import DlqReplayClaim
from common.redis import RedisManager
from common.security import (
    SERVICE_TOKEN_HEADER,
    ServiceKeyBinding,
    extract_bearer_token,
    load_ed25519_private_key,
    mint_service_token,
    verify_resource_assertion,
)
from services.authorization.abac_engine import (
    build_temporal_context,
    evaluate_abac_ast,
    permission_matches_pattern,
    validate_abac_ast,
)
from services.authorization.config import AuthorizationSettings
from services.authorization.models import (
    AbacPolicy,
    AssignmentScope,
    AssignmentStatus,
    AuthzOutboxEvent,
    AuthzProcessedEvent,
    BootstrapStatus,
    BreakGlassReviewStatus,
    BreakGlassSession,
    BreakGlassStatus,
    DecisionLog,
    DecisionOutcome,
    DlqReplayState,
    PLATFORM_SENTINEL_TENANT_ID,
    Permission,
    PolicyEffect,
    PolicyVersion,
    Role,
    RoleAssignment,
    RoleCategory,
    RoleHierarchy,
    RolePermission,
    RoleStatus,
    RolloutEnforcementMode,
    ScopeType,
    SoDRule,
    SoDRuleType,
    SubjectVersion,
    TenantRolloutState,
    UserPermissionDeny,
)
from services.authorization.schemas import (
    AbacPolicyCreateRequest,
    AbacPolicyPublic,
    AbacPolicyUpdateRequest,
    AssignmentPublic,
    AssignmentScopePublic,
    BatchEvaluateRequest,
    BatchEvaluateResponse,
    BootstrapOwnerProvisionRequest,
    BootstrapOwnerProvisionResponse,
    BreakGlassActivateRequest,
    BreakGlassPublic,
    BreakGlassReviewRequest,
    CustomPermissionCreateRequest,
    DecisionLogPublic,
    EvaluateRequest,
    EvaluateResourceInput,
    EvaluateSubjectInput,
    InternalPermissionSyncRequest,
    InternalPermissionSyncResponse,
    MyPermissionsResponse,
    PermissionPublic,
    RoleAssignmentCreateRequest,
    RoleAssignmentUpdateRequest,
    RoleCreateRequest,
    RolePublic,
    RoleUpdateRequest,
    SoDRuleCreateRequest,
    SoDRulePublic,
    TenantRolloutPublic,
    TenantRolloutUpdateRequest,
)
from services.authorization.seed import role_uuid
from shared.context import ActorContext
from shared.events import EventEnvelope

logger = get_logger("uhms.authorization.service")


@dataclass(frozen=True)
class ServiceTrustPolicy:
    """Blocker C registry policy defining what namespaces and resource attributes a service owns."""

    owned_resource_types: frozenset[str]
    allowed_permission_namespaces: frozenset[str]


# Explicit Blocker C cross-service attribute & namespace authority matrix.
SERVICE_TRUST_REGISTRY: dict[str, ServiceTrustPolicy] = {
    "gateway": ServiceTrustPolicy(
        owned_resource_types=frozenset(),
        allowed_permission_namespaces=frozenset({"*"}),
    ),
    "authorization": ServiceTrustPolicy(
        owned_resource_types=frozenset(
            {
                "role",
                "assignment",
                "abac_policy",
                "sod_rule",
                "break_glass_session",
                "permission",
                "decision_log",
                "authorization",
                "platform",
            }
        ),
        allowed_permission_namespaces=frozenset({"authorization", "platform"}),
    ),
    "platform": ServiceTrustPolicy(
        owned_resource_types=frozenset(
            {
                "platform_operator",
                "platform_setting",
                "onboarding_workflow",
                "subscription_plan",
                "hospital_subscription",
                "subscription_invoice",
                "subscription_ledger_entry",
                "feature_flag",
                "tenant_feature_override",
                "tenant_usage_counter",
                "platform_audit_log",
                "platform_hospital",
            }
        ),
        allowed_permission_namespaces=frozenset({"platform"}),
    ),
    "tenant": ServiceTrustPolicy(
        owned_resource_types=frozenset(
            {
                "hospital",
                "branch",
                "department",
                "building",
                "floor",
                "ward",
                "room",
                "membership",
                "numbering",
                "tenant",
            }
        ),
        allowed_permission_namespaces=frozenset({"tenant", "authorization"}),
    ),
    "auth": ServiceTrustPolicy(
        owned_resource_types=frozenset({"user", "session"}),
        allowed_permission_namespaces=frozenset({"auth"}),
    ),
    "patient": ServiceTrustPolicy(
        owned_resource_types=frozenset({"patient_record", "patient"}),
        allowed_permission_namespaces=frozenset({"patient"}),
    ),
    "emr": ServiceTrustPolicy(
        owned_resource_types=frozenset({"clinical_note"}),
        allowed_permission_namespaces=frozenset({"emr", "patient"}),
    ),
    "clinical_orders": ServiceTrustPolicy(
        owned_resource_types=frozenset({"emergency_order", "order"}),
        allowed_permission_namespaces=frozenset({"clinical_orders", "patient"}),
    ),
    "pharmacy": ServiceTrustPolicy(
        owned_resource_types=frozenset({"dispensation", "medication_dispense"}),
        allowed_permission_namespaces=frozenset({"pharmacy", "patient"}),
    ),
    "billing": ServiceTrustPolicy(
        owned_resource_types=frozenset({"invoice", "refund"}),
        allowed_permission_namespaces=frozenset({"billing", "patient"}),
    ),
}

RESOURCE_TYPE_OWNERS: dict[str, str] = {
    rtype: svc_name
    for svc_name, policy in SERVICE_TRUST_REGISTRY.items()
    for rtype in policy.owned_resource_types
}

SENSITIVE_CLASSIFICATIONS = frozenset({"restricted", "highly_sensitive", "confidential"})

_ROUTINE_AUDIT_PREFIXES = ("tenant:", "authorization:", "patient:", "emr:", "billing:", "pharmacy:", "platform:")

# Lua script updating cached version ONLY if absent, expired, matching expected stale marker,
# or strictly advancing an integer version (`v:<N>`). Never clears another writer's `stale:*`!
_LUA_RECONSTRUCT_VERSION = """
local cur = redis.call('GET', KEYS[1])
local new_val = ARGV[1]
local expected_stale = ARGV[2]
local new_num = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
if not cur then
    redis.call('SET', KEYS[1], new_val, 'EX', ttl)
    return 1
end
if expected_stale ~= '' and cur == expected_stale then
    redis.call('SET', KEYS[1], new_val, 'EX', ttl)
    return 1
end
if string.sub(cur, 1, 2) == 'v:' then
    local cur_num = tonumber(string.sub(cur, 3)) or 0
    if cur_num <= new_num then
        redis.call('SET', KEYS[1], new_val, 'EX', ttl)
        return 1
    end
end
return 0
"""

_LUA_COMMIT_VERSION = """
local cur = redis.call('GET', KEYS[1])
local new_val = ARGV[1]
local my_stale = ARGV[2]
local new_num = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
if not cur or cur == my_stale then
    redis.call('SET', KEYS[1], new_val, 'EX', ttl)
    return 1
end
if string.sub(cur, 1, 2) == 'v:' then
    local cur_num = tonumber(string.sub(cur, 3)) or 0
    if cur_num < new_num then
        redis.call('SET', KEYS[1], new_val, 'EX', ttl)
        return 1
    end
end
return 0
"""

_LUA_FLUSH_VERSION = """
local cur = redis.call('GET', KEYS[1])
local new_val = ARGV[1]
local new_num = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
if not cur or string.sub(cur, 1, 6) == 'stale:' then
    redis.call('SET', KEYS[1], new_val, 'EX', ttl)
    return 1
end
if string.sub(cur, 1, 2) == 'v:' then
    local cur_num = tonumber(string.sub(cur, 3)) or 0
    if cur_num <= new_num then
        redis.call('SET', KEYS[1], new_val, 'EX', ttl)
        return 1
    end
end
return 0
"""


@dataclass
class SubjectSnapshot:
    """Authoritative or version-fenced snapshot of a subject's RBAC grants & denies."""

    tenant_version: int
    subject_version: int
    is_revoked: bool
    is_globally_deactivated: bool
    role_ids: list[UUID]
    role_codes: list[str]
    permission_codes: list[str]
    # List of {role_id, scope_type, branch_id, department_id, owner_user_id, permissions}
    scoped_grants: list[dict[str, Any]]
    denied_permission_codes: list[str]
    active_break_glass: list[dict[str, Any]]
    earliest_expiry_epoch: int | None = None

    def to_json(self) -> str:
        return json.dumps(
            {
                "tv": self.tenant_version,
                "sv": self.subject_version,
                "rev": self.is_revoked,
                "gdeact": self.is_globally_deactivated,
                "rids": [str(r) for r in self.role_ids],
                "rcodes": self.role_codes,
                "perms": self.permission_codes,
                "grants": self.scoped_grants,
                "denies": self.denied_permission_codes,
                "bg": self.active_break_glass,
                "exp": self.earliest_expiry_epoch,
            }
        )

    @classmethod
    def from_json(cls, raw: str) -> SubjectSnapshot:
        data = json.loads(raw)
        return cls(
            tenant_version=int(data["tv"]),
            subject_version=int(data["sv"]),
            is_revoked=bool(data["rev"]),
            is_globally_deactivated=bool(data.get("gdeact", False)),
            role_ids=[UUID(r) for r in data["rids"]],
            role_codes=list(data["rcodes"]),
            permission_codes=list(data["perms"]),
            scoped_grants=list(data["grants"]),
            denied_permission_codes=list(data["denies"]),
            active_break_glass=list(data["bg"]),
            earliest_expiry_epoch=data.get("exp"),
        )


def _tid_key(tenant_id: UUID | None) -> str:
    return str(tenant_id or PLATFORM_SENTINEL_TENANT_ID)


def _tver_key(tenant_id: UUID | None) -> str:
    return f"authz:tver:{_tid_key(tenant_id)}"


def _uver_key(tenant_id: UUID | None, user_id: UUID) -> str:
    return f"authz:uver:{_tid_key(tenant_id)}:{user_id}"


def _snap_key(tenant_id: UUID | None, user_id: UUID, tv: int, uv: int) -> str:
    return f"authz:snap:{_tid_key(tenant_id)}:{user_id}:tv{tv}:uv{uv}"


class AuthorizationService:
    """Encapsulates all UHMS Authorization PDP evaluation, PAP CRUD, and event consumption."""

    def __init__(
        self,
        *,
        settings: AuthorizationSettings,
        redis_manager: RedisManager,
        internal_db_manager: DatabaseManager,
        http_client: Any | None = None,
        service_public_keys: dict[str, Any] | None = None,
        service_key_bindings: dict[str, ServiceKeyBinding] | None = None,
    ) -> None:
        self.settings = settings
        self.redis_manager = redis_manager
        self.internal_db_manager = internal_db_manager
        self.http_client = http_client
        reg_keys, reg_bindings = settings.parsed_service_key_registry()
        self._service_public_keys = dict(service_public_keys) if service_public_keys is not None else reg_keys
        self._service_key_bindings = (
            dict(service_key_bindings)
            if service_key_bindings is not None
            else (reg_bindings if reg_bindings else None)
        )

    # ------------------------------------------------------------------
    # Redis version fence & snapshot reconstruction (Blocker A)
    # ------------------------------------------------------------------

    def _require_redis(self):
        if not self.redis_manager.enabled:
            raise ServiceUnavailableException(
                "Authorization policy cache/fence requires Redis.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            )
        client = self.redis_manager.get_client()
        if client is None:
            raise ServiceUnavailableException(
                "Authorization Redis dependency is unavailable.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            )
        return client

    @staticmethod
    async def _ensure_policy_version_row(session: AsyncSession, tenant_id: UUID | None, *, lock: bool = False) -> PolicyVersion:
        eff_tid = tenant_id or PLATFORM_SENTINEL_TENANT_ID
        stmt = select(PolicyVersion).where(PolicyVersion.tenant_id == eff_tid)
        if lock:
            stmt = stmt.with_for_update()
        row = (await session.execute(stmt)).scalar_one_or_none()
        if row is None:
            insert_stmt = (
                pg_insert(PolicyVersion)
                .values(tenant_id=eff_tid, version=1, updated_at=datetime.now(UTC))
                .on_conflict_do_nothing(index_elements=["tenant_id"])
            )
            await session.execute(insert_stmt)
            await session.flush()
            stmt = select(PolicyVersion).where(PolicyVersion.tenant_id == eff_tid)
            if lock:
                stmt = stmt.with_for_update()
            row = (await session.execute(stmt)).scalar_one()
        return row

    @staticmethod
    async def _ensure_subject_version_row(
        session: AsyncSession,
        tenant_id: UUID | None,
        user_id: UUID,
        *,
        lock: bool = False,
    ) -> SubjectVersion:
        eff_tid = tenant_id or PLATFORM_SENTINEL_TENANT_ID
        stmt = select(SubjectVersion).where(
            SubjectVersion.tenant_id == eff_tid,
            SubjectVersion.user_id == user_id,
        )
        if lock:
            stmt = stmt.with_for_update()
        row = (await session.execute(stmt)).scalar_one_or_none()
        if row is None:
            insert_stmt = (
                pg_insert(SubjectVersion)
                .values(
                    tenant_id=eff_tid,
                    user_id=user_id,
                    version=1,
                    is_revoked=False,
                    updated_at=datetime.now(UTC),
                )
                .on_conflict_do_nothing(index_elements=["tenant_id", "user_id"])
            )
            await session.execute(insert_stmt)
            await session.flush()
            stmt = select(SubjectVersion).where(
                SubjectVersion.tenant_id == eff_tid,
                SubjectVersion.user_id == user_id,
            )
            if lock:
                stmt = stmt.with_for_update()
            row = (await session.execute(stmt)).scalar_one()
        return row

    async def _begin_tenant_mutation(
        self,
        tenant_id: UUID | None,
        target_user_id: UUID | None = None,
    ) -> tuple[str, list[str]]:
        """Fail closed if Redis is down, acquire PG `FOR UPDATE` fence FIRST, and set `stale:{tx}`."""
        redis = self._require_redis()
        tx_id = str(uuid.uuid4())
        stale_val = f"stale:{tx_id}"
        keys_invalidated: list[str] = [_tver_key(tenant_id)]
        if target_user_id is not None:
            keys_invalidated.append(_uver_key(tenant_id, target_user_id))
        try:
            pipe = redis.pipeline(transaction=True)
            for key in keys_invalidated:
                pipe.set(key, stale_val, ex=3600)
            await pipe.execute()
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("Redis fence invalidation failed; failing closed", extra={"error_type": type(exc).__name__})
            raise ServiceUnavailableException(
                "Authorization version fence unavailable; mutation aborted.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            ) from exc
        return stale_val, keys_invalidated

    async def _commit_tenant_mutation(
        self,
        runtime_session: AsyncSession,
        *,
        tenant_id: UUID | None,
        stale_val: str,
        target_user_id: UUID | None = None,
    ) -> int:
        """Commit tenant runtime changes inside PG `FOR UPDATE` fence, re-stamp `stale` lock, bump versions, and advance Redis."""
        redis = self._require_redis()
        eff_tid = tenant_id or PLATFORM_SENTINEL_TENANT_ID
        async with self.internal_db_manager.session(
            tenant_id=tenant_id,
            user_id=target_user_id,
            internal_service=True,
        ) as ver_session:
            pv = await self._ensure_policy_version_row(ver_session, tenant_id, lock=True)
            sv: SubjectVersion | None = None
            if target_user_id is not None:
                sv = await self._ensure_subject_version_row(ver_session, tenant_id, target_user_id, lock=True)

            # D1: Re-stamp `stale:{tx}` AFTER acquiring `FOR UPDATE` (blocks all concurrent `FOR SHARE` readers!)
            # and BEFORE committing `runtime_session` so no reader can ever restore `v:{old_tv}` across commit.
            try:
                pipe = redis.pipeline(transaction=True)
                pipe.set(_tver_key(eff_tid), stale_val, ex=3600)
                if target_user_id is not None:
                    pipe.set(_uver_key(eff_tid, target_user_id), stale_val, ex=3600)
                await pipe.execute()
            except (RedisError, OSError, TimeoutError) as exc:
                await runtime_session.rollback()
                await ver_session.rollback()
                raise ServiceUnavailableException(
                    "Authorization Redis fence lost before commit; transaction rolled back safely.",
                    error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
                ) from exc

            # Commit actual runtime CRUD session strictly while `FOR UPDATE` lock is held!
            await runtime_session.commit()

            now = datetime.now(UTC)
            pv.version += 1
            pv.updated_at = now
            pv.invalidation_pending = True
            if sv is not None:
                sv.version += 1
                sv.updated_at = now
                sv.invalidation_pending = True
            await ver_session.flush()
            new_tv = pv.version
            new_uv = sv.version if sv is not None else None
            await ver_session.commit()

        # Post-commit monotonic Redis advancement; if Redis fails here, `stale:*` (EX=3600) AND
        # `invalidation_pending=True` stay active so readers force PG `FOR SHARE` reads cleanly.
        try:
            await redis.eval(
                _LUA_COMMIT_VERSION,
                1,
                _tver_key(eff_tid),
                f"v:{new_tv}",
                stale_val,
                str(new_tv),
                "3600",
            )
            if target_user_id is not None and new_uv is not None:
                await redis.eval(
                    _LUA_COMMIT_VERSION,
                    1,
                    _uver_key(eff_tid, target_user_id),
                    f"v:{new_uv}",
                    stale_val,
                    str(new_uv),
                    "3600",
                )
            async with self.internal_db_manager.session(
                tenant_id=tenant_id, user_id=target_user_id, internal_service=True
            ) as clr_session:
                pv_c = await self._ensure_policy_version_row(clr_session, tenant_id, lock=True)
                if pv_c.version == new_tv:
                    pv_c.invalidation_pending = False
                if target_user_id is not None and new_uv is not None:
                    sv_c = await self._ensure_subject_version_row(clr_session, tenant_id, target_user_id, lock=True)
                    if sv_c.version == new_uv:
                        sv_c.invalidation_pending = False
                await clr_session.commit()
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning(
                "Post-commit Redis version advance failed; durable stale fence + pending flag remain active",
                extra={"error_type": type(exc).__name__},
            )
        return new_tv

    async def _reconstruct_subject_snapshot(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID | None,
        user_id: UUID,
        observed_tver: str | None,
        observed_uver: str | None,
    ) -> SubjectSnapshot:
        """Read authoritative PG state under `FOR SHARE` on `policy_versions` and rebuild cache."""
        eff_tid = tenant_id or PLATFORM_SENTINEL_TENANT_ID
        now = datetime.now(UTC)

        # Acquire PG `FOR SHARE` lock on `policy_versions` so any concurrent mutator commits first.
        pv_stmt = select(PolicyVersion).where(PolicyVersion.tenant_id == eff_tid).with_for_update(read=True)
        pv = (await session.execute(pv_stmt)).scalar_one_or_none()
        if pv is None:
            pv = await self._ensure_policy_version_row(session, tenant_id, lock=False)
        tv = pv.version

        sv_stmt = (
            select(SubjectVersion)
            .where(
                SubjectVersion.tenant_id.in_(list({eff_tid, PLATFORM_SENTINEL_TENANT_ID})),
                SubjectVersion.user_id == user_id,
            )
            .with_for_update(read=True)
        )
        sv_rows = (await session.execute(sv_stmt)).scalars().all()
        sv_by_tid = {row.tenant_id: row for row in sv_rows}
        sv = sv_by_tid.get(eff_tid)
        sentinel_sv = sv_by_tid.get(PLATFORM_SENTINEL_TENANT_ID)
        uv = sv.version if sv else 1
        is_revoked = bool(sv.is_revoked) if sv else False
        is_globally_deactivated = bool(sv.is_globally_deactivated if sv else False) or bool(
            sentinel_sv.is_globally_deactivated if sentinel_sv else False
        )

        # Load active assignments within temporal window (`valid_from <= now` and (`valid_until IS NULL` or `valid_until > now`)).
        if tenant_id is None:
            assign_filter = and_(
                RoleAssignment.tenant_id.is_(None),
                RoleAssignment.scope_type == ScopeType.PLATFORM,
            )
        else:
            assign_filter = and_(
                RoleAssignment.tenant_id == tenant_id,
                RoleAssignment.scope_type != ScopeType.PLATFORM,
            )

        assign_rows = (
            await session.execute(
                select(RoleAssignment).where(
                    assign_filter,
                    RoleAssignment.user_id == user_id,
                    RoleAssignment.status == AssignmentStatus.ACTIVE,
                    RoleAssignment.valid_from <= now,
                    or_(RoleAssignment.valid_until.is_(None), RoleAssignment.valid_until > now),
                )
            )
        ).scalars().all()

        earliest_expiry: datetime | None = None
        for a in assign_rows:
            if a.valid_until is not None and (earliest_expiry is None or a.valid_until < earliest_expiry):
                earliest_expiry = a.valid_until

        assignment_ids = [a.id for a in assign_rows]
        scopes_by_assignment: dict[UUID, list[AssignmentScope]] = {aid: [] for aid in assignment_ids}
        if assignment_ids:
            scope_rows = (
                await session.execute(
                    select(AssignmentScope).where(AssignmentScope.assignment_id.in_(assignment_ids))
                )
            ).scalars().all()
            for sc in scope_rows:
                scopes_by_assignment.setdefault(sc.assignment_id, []).append(sc)

        direct_role_ids = list({a.role_id for a in assign_rows})
        role_map: dict[UUID, Role] = {}
        inherited_role_ids: set[UUID] = set(direct_role_ids)
        role_effective_perms: dict[UUID, set[str]] = {}

        if direct_role_ids:
            # Resolve roles + bounded 1-hop/multi-hop same-scope inheritance
            tenant_role_filter = (
                or_(Role.tenant_id.is_(None), Role.tenant_id == tenant_id)
                if tenant_id is not None
                else Role.tenant_id.is_(None)
            )
            all_roles = (
                await session.execute(
                    select(Role).where(
                        tenant_role_filter,
                        Role.status == RoleStatus.ACTIVE,
                        Role.deleted_at.is_(None),
                    )
                )
            ).scalars().all()
            role_map = {r.id: r for r in all_roles}

            # Build parent lookup (`child_role_id -> [parent_role_id]`)
            hier_rows = (
                await session.execute(
                    select(RoleHierarchy).where(
                        or_(RoleHierarchy.tenant_id.is_(None), RoleHierarchy.tenant_id == tenant_id)
                        if tenant_id is not None
                        else RoleHierarchy.tenant_id.is_(None)
                    )
                )
            ).scalars().all()
            parents_of: dict[UUID, list[UUID]] = {}
            for h in hier_rows:
                parents_of.setdefault(h.child_role_id, []).append(h.parent_role_id)

            # BFS ancestors up to max depth 4 (cycle-safe visited tracking)
            ancestors_by_role: dict[UUID, set[UUID]] = {}
            for rid in direct_role_ids:
                if rid not in role_map:
                    continue
                visited: set[UUID] = set()
                frontier: list[tuple[UUID, int]] = [(rid, 0)]
                while frontier:
                    cur, depth = frontier.pop(0)
                    if cur in visited or cur not in role_map:
                        continue
                    visited.add(cur)
                    if depth < 4:
                        for pid in parents_of.get(cur, ()):
                            if pid not in visited:
                                frontier.append((pid, depth + 1))
                ancestors_by_role[rid] = visited
                inherited_role_ids.update(visited)

            # Fetch role permissions & permission metadata
            rp_rows = (
                await session.execute(
                    select(RolePermission, Permission)
                    .join(Permission, Permission.id == RolePermission.permission_id)
                    .where(RolePermission.role_id.in_(list(inherited_role_ids)))
                )
            ).all()
            direct_perms_by_role: dict[UUID, list[Permission]] = {}
            for rp, perm in rp_rows:
                direct_perms_by_role.setdefault(rp.role_id, []).append(perm)

            for rid in direct_role_ids:
                if rid not in role_map:
                    continue
                perms_for_role: set[str] = set()
                for ancestor_id in ancestors_by_role.get(rid, set()):
                    is_direct = ancestor_id == rid
                    for perm in direct_perms_by_role.get(ancestor_id, ()):
                        if tenant_id is not None and perm.is_platform_only:
                            continue
                        if is_direct or perm.is_inheritable:
                            perms_for_role.add(perm.code)
                role_effective_perms[rid] = perms_for_role

        all_perm_codes: set[str] = set()
        scoped_grants: list[dict[str, Any]] = []
        active_role_ids: list[UUID] = []
        active_role_codes: list[str] = []

        for a in assign_rows:
            role_obj = role_map.get(a.role_id)
            if role_obj is None:
                continue
            p_set = sorted(role_effective_perms.get(a.role_id, set()))
            all_perm_codes.update(p_set)
            if a.role_id not in active_role_ids:
                active_role_ids.append(a.role_id)
                active_role_codes.append(role_obj.code)
            sc_list = scopes_by_assignment.get(a.id) or []
            if not sc_list:
                scoped_grants.append(
                    {
                        "role_id": str(a.role_id),
                        "role_code": role_obj.code,
                        "scope_type": a.scope_type.value,
                        "branch_id": None,
                        "department_id": None,
                        "owner_user_id": None,
                        "permissions": p_set,
                    }
                )
            else:
                for sc in sc_list:
                    scoped_grants.append(
                        {
                            "role_id": str(a.role_id),
                            "role_code": role_obj.code,
                            "scope_type": a.scope_type.value,
                            "branch_id": str(sc.branch_id) if sc.branch_id else None,
                            "department_id": str(sc.department_id) if sc.department_id else None,
                            "owner_user_id": str(sc.resource_owner_user_id) if sc.resource_owner_user_id else None,
                            "permissions": p_set,
                        }
                    )

        # User explicit denies
        denied_codes: list[str] = []
        if tenant_id is not None:
            deny_rows = (
                await session.execute(
                    select(UserPermissionDeny, Permission.code)
                    .join(Permission, Permission.id == UserPermissionDeny.permission_id)
                    .where(
                        UserPermissionDeny.tenant_id == tenant_id,
                        UserPermissionDeny.user_id == user_id,
                        or_(UserPermissionDeny.expires_at.is_(None), UserPermissionDeny.expires_at > now),
                    )
                )
            ).all()
            for d_row, p_code in deny_rows:
                denied_codes.append(p_code)
                if d_row.expires_at is not None and (earliest_expiry is None or d_row.expires_at < earliest_expiry):
                    earliest_expiry = d_row.expires_at

        # Active break-glass sessions
        bg_list: list[dict[str, Any]] = []
        if tenant_id is not None:
            bg_rows = (
                await session.execute(
                    select(BreakGlassSession).where(
                        BreakGlassSession.tenant_id == tenant_id,
                        BreakGlassSession.user_id == user_id,
                        BreakGlassSession.status == BreakGlassStatus.ACTIVE,
                        BreakGlassSession.expires_at > now,
                    )
                )
            ).scalars().all()
            for bg in bg_rows:
                bg_list.append(
                    {
                        "id": str(bg.id),
                        "branch_id": str(bg.branch_id) if bg.branch_id else None,
                        "target_resource_type": bg.target_resource_type,
                        "target_resource_id": str(bg.target_resource_id) if bg.target_resource_id else None,
                        "expires_at": bg.expires_at.isoformat(),
                    }
                )
                if earliest_expiry is None or bg.expires_at < earliest_expiry:
                    earliest_expiry = bg.expires_at

        snap_ttl = self.settings.AUTHZ_CACHE_TTL_SECONDS
        earliest_epoch: int | None = None
        if earliest_expiry is not None:
            earliest_epoch = int(earliest_expiry.timestamp())
            remaining = max(1, int((earliest_expiry - now).total_seconds()))
            snap_ttl = min(snap_ttl, remaining)

        snap = SubjectSnapshot(
            tenant_version=tv,
            subject_version=uv,
            is_revoked=is_revoked,
            is_globally_deactivated=is_globally_deactivated,
            role_ids=active_role_ids,
            role_codes=active_role_codes,
            permission_codes=sorted(all_perm_codes),
            scoped_grants=scoped_grants,
            denied_permission_codes=sorted(set(denied_codes)),
            active_break_glass=bg_list,
            earliest_expiry_epoch=earliest_epoch,
        )

        # Write reconstructed version & snapshot safely via CAS
        redis = self._require_redis()
        try:
            await redis.eval(
                _LUA_RECONSTRUCT_VERSION,
                1,
                _tver_key(eff_tid),
                f"v:{tv}",
                observed_tver or "",
                str(tv),
                "3600",
            )
            await redis.eval(
                _LUA_RECONSTRUCT_VERSION,
                1,
                _uver_key(eff_tid, user_id),
                f"v:{uv}",
                observed_uver or "",
                str(uv),
                "3600",
            )
            await redis.set(
                _snap_key(eff_tid, user_id, tv, uv),
                snap.to_json(),
                ex=max(1, snap_ttl),
            )
        except (RedisError, OSError, TimeoutError) as exc:
            raise ServiceUnavailableException(
                "Authorization cache reconstruction failed.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            ) from exc

        return snap

    async def _get_or_load_snapshot(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID | None,
        user_id: UUID,
    ) -> SubjectSnapshot:
        """Verify PG authoritative versions/pending flags (O(1) PK/unique lookups), fail closed on Redis outage."""
        redis = self._require_redis()
        eff_tid = tenant_id or PLATFORM_SENTINEL_TENANT_ID

        # O(1) indexed point lookups against authoritative PostgreSQL fence/status rows.
        pv_row = (
            await session.execute(
                select(PolicyVersion.version, PolicyVersion.invalidation_pending).where(
                    PolicyVersion.tenant_id == eff_tid
                )
            )
        ).first()
        pg_tv = int(pv_row[0]) if pv_row is not None else 1
        pg_pv_pending = bool(pv_row[1]) if pv_row is not None else False

        sv_rows = (
            await session.execute(
                select(
                    SubjectVersion.tenant_id,
                    SubjectVersion.version,
                    SubjectVersion.invalidation_pending,
                    SubjectVersion.is_revoked,
                    SubjectVersion.is_globally_deactivated,
                ).where(
                    SubjectVersion.tenant_id.in_(list({eff_tid, PLATFORM_SENTINEL_TENANT_ID})),
                    SubjectVersion.user_id == user_id,
                )
            )
        ).all()
        sv_by_tid = {row[0]: row for row in sv_rows}
        local_sv = sv_by_tid.get(eff_tid)
        sentinel_sv = sv_by_tid.get(PLATFORM_SENTINEL_TENANT_ID)

        pg_uv = int(local_sv[1]) if local_sv is not None else 1
        pg_sv_pending = bool(local_sv[2]) if local_sv is not None else False
        pg_revoked = bool(local_sv[3]) if local_sv is not None else False
        sentinel_pending = bool(sentinel_sv[2]) if sentinel_sv is not None else False
        pg_global_deact = bool(local_sv[4] if local_sv is not None else False) or bool(
            sentinel_sv[4] if sentinel_sv is not None else False
        )

        try:
            tver_raw, uver_raw = await redis.mget(_tver_key(eff_tid), _uver_key(eff_tid, user_id))
            if (
                not pg_pv_pending
                and not pg_sv_pending
                and not sentinel_pending
                and tver_raw
                and uver_raw
                and tver_raw.startswith("v:")
                and uver_raw.startswith("v:")
            ):
                tv = int(tver_raw[2:])
                uv = int(uver_raw[2:])
                if tv == pg_tv and uv == pg_uv:
                    snap_raw = await redis.get(_snap_key(eff_tid, user_id, tv, uv))
                    if snap_raw:
                        snap = SubjectSnapshot.from_json(snap_raw)
                        fresh_expiry = (
                            snap.earliest_expiry_epoch is None
                            or snap.earliest_expiry_epoch > int(datetime.now(UTC).timestamp())
                        )
                        if (
                            fresh_expiry
                            and snap.is_revoked == pg_revoked
                            and snap.is_globally_deactivated == pg_global_deact
                        ):
                            return snap
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("Redis lookup failed; failing closed", extra={"error_type": type(exc).__name__})
            raise ServiceUnavailableException(
                "Authorization policy cache unavailable.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            ) from exc

        return await self._reconstruct_subject_snapshot(
            session,
            tenant_id=tenant_id,
            user_id=user_id,
            observed_tver=tver_raw,
            observed_uver=uver_raw,
        )

    # ------------------------------------------------------------------
    # Caller attribute authority validation (Blocker C)
    # ------------------------------------------------------------------

    def _validate_caller_authority(
        self,
        *,
        caller: ActorContext,
        permission_code: str,
        resource: EvaluateResourceInput | None,
        resource_assertion_token: str | None,
    ) -> dict[str, Any] | None:
        caller_service = caller.service_name or ""
        policy = SERVICE_TRUST_REGISTRY.get(caller_service)
        if policy is None:
            raise ForbiddenException(
                f"Calling service '{caller_service}' is not registered in the authorization trust matrix.",
                error_code="CALLER_SERVICE_UNTRUSTED",
            )

        perm_namespace = permission_code.split(":", 1)[0]
        if "*" not in policy.allowed_permission_namespaces and perm_namespace not in policy.allowed_permission_namespaces:
            raise ForbiddenException(
                f"Service '{caller_service}' is not authorized to evaluate namespace '{perm_namespace}'.",
                error_code="NAMESPACE_AUTHORITY_DENIED",
            )

        if resource is None:
            if resource_assertion_token:
                raise ForbiddenException(
                    "Resource assertion supplied without target resource context.",
                    error_code="ATTRIBUTE_AUTHORITY_DENIED",
                )
            return None

        has_protected_attrs = bool(
            resource.owner_user_id is not None
            or resource.assigned_user_ids
            or resource.created_by is not None
            or resource.classification.lower() in SENSITIVE_CLASSIFICATIONS
        )
        # Validate any explicitly supplied assertion; require it whenever non-owning caller asserts protected attrs.
        if not resource_assertion_token:
            if not has_protected_attrs or resource.type in policy.owned_resource_types:
                return None

        expected_owner = RESOURCE_TYPE_OWNERS.get(resource.type)
        if expected_owner is None or not resource_assertion_token:
            raise ForbiddenException(
                f"Service '{caller_service}' cannot assert protected attributes for resource type '{resource.type}' without a signed resource assertion.",
                error_code="ATTRIBUTE_AUTHORITY_DENIED",
            )

        raw_token = (
            extract_bearer_token(resource_assertion_token)
            if resource_assertion_token.lower().startswith("bearer ")
            else resource_assertion_token
        )
        claims = verify_resource_assertion(
            raw_token,
            public_keys=self._service_public_keys,
            issuer=self.settings.SERVICE_TOKEN_ISSUER,
            expected_owner_service=expected_owner,
            expected_caller_service=caller_service,
            key_bindings=self._service_key_bindings,
        )
        if claims.get("resource_type") != resource.type:
            raise ForbiddenException(
                "Resource assertion resource_type mismatch.",
                error_code="ATTRIBUTE_AUTHORITY_DENIED",
            )
        if not resource.id or not resource.id.strip() or claims.get("resource_id") != resource.id:
            raise ForbiddenException(
                "Resource assertion requires a matching non-empty resource_id.",
                error_code="ATTRIBUTE_AUTHORITY_DENIED",
            )
        if resource.tenant_id is None or claims.get("tenant_id") != str(resource.tenant_id):
            raise ForbiddenException(
                "Resource assertion requires a matching tenant_id.",
                error_code="ATTRIBUTE_AUTHORITY_DENIED",
            )
        if resource.branch_id is not None:
            if claims.get("branch_id") != str(resource.branch_id):
                raise ForbiddenException(
                    "Resource assertion requires matching branch_id on branch-scoped resource.",
                    error_code="ATTRIBUTE_AUTHORITY_DENIED",
                )
        elif claims.get("branch_id") is not None:
            raise ForbiddenException(
                "Resource assertion branch_id mismatch.",
                error_code="ATTRIBUTE_AUTHORITY_DENIED",
            )
        if str(claims.get("permission", "")).strip().lower() != permission_code:
            raise ForbiddenException(
                "Resource assertion permission mismatch.",
                error_code="ATTRIBUTE_AUTHORITY_DENIED",
            )
        if resource.owner_user_id is not None and claims.get("owner_user_id") != str(resource.owner_user_id):
            raise ForbiddenException(
                "Resource assertion owner_user_id mismatch.",
                error_code="ATTRIBUTE_AUTHORITY_DENIED",
            )
        if resource.created_by is not None and claims.get("created_by") != str(resource.created_by):
            raise ForbiddenException(
                "Resource assertion created_by mismatch.",
                error_code="ATTRIBUTE_AUTHORITY_DENIED",
            )
        if resource.assigned_user_ids:
            claimed_assigned = set(claims.get("assigned_user_ids") or [])
            if not {str(uid) for uid in resource.assigned_user_ids}.issubset(claimed_assigned):
                raise ForbiddenException(
                    "Resource assertion assigned_user_ids mismatch.",
                    error_code="ATTRIBUTE_AUTHORITY_DENIED",
                )
        if resource.classification.lower() in SENSITIVE_CLASSIFICATIONS:
            if claims.get("classification", "").lower() != resource.classification.lower():
                raise ForbiddenException(
                    "Resource assertion classification mismatch.",
                    error_code="ATTRIBUTE_AUTHORITY_DENIED",
                )
        return claims

    async def _enforce_resource_assertion_replay(
        self,
        claims: dict[str, Any] | None,
    ) -> None:
        """Consume signed resource-assertion `jti` atomically in Redis so single-item & batch replays fail."""
        if claims is None:
            return
        jti_str = str(claims["jti"])
        redis = self._require_redis()
        exp_ts = int(claims.get("exp") or 0)
        ttl_sec = max(1, exp_ts - int(datetime.now(UTC).timestamp()) + 5) if exp_ts else 65
        try:
            accepted = await redis.set(f"authz:resjti:{jti_str}", "1", ex=ttl_sec, nx=True)
        except (RedisError, OSError, TimeoutError) as exc:
            raise ServiceUnavailableException(
                "Authorization replay protection unavailable.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            ) from exc
        if not accepted:
            raise ForbiddenException(
                "Resource assertion token replay detected.",
                error_code="RESOURCE_ASSERTION_REPLAY",
            )

    # ------------------------------------------------------------------
    # Core 8-step PDP Evaluation Engine (Deny-Overrides)
    # ------------------------------------------------------------------

    @staticmethod
    def _grant_matches_scope(
        grant: dict[str, Any],
        subject: EvaluateSubjectInput,
        resource: EvaluateResourceInput | None,
        *,
        allow_platform_target_tenant: bool = False,
    ) -> bool:
        scope_type = grant["scope_type"]
        if scope_type == ScopeType.PLATFORM.value:
            return subject.tenant_id is None and (
                resource is None or resource.tenant_id is None or allow_platform_target_tenant
            )
        if scope_type == ScopeType.TENANT.value:
            # Tenant-wide role grant: if a branch_id is present on subject/resource, branch role is not needed
            # unless subject explicitly passed an unmatching branch constraint (never overrides inactive branch verified at gateway/scope).
            return True
        if scope_type == ScopeType.BRANCH.value:
            req_branch = (
                str(resource.branch_id)
                if resource and resource.branch_id
                else (str(subject.branch_id) if subject.branch_id else None)
            )
            return grant["branch_id"] is not None and req_branch == grant["branch_id"]
        if scope_type == ScopeType.DEPARTMENT.value:
            req_branch = (
                str(resource.branch_id)
                if resource and resource.branch_id
                else (str(subject.branch_id) if subject.branch_id else None)
            )
            req_dept = str(resource.department_id) if resource and resource.department_id else None
            return (
                grant["branch_id"] is not None
                and grant["department_id"] is not None
                and req_branch == grant["branch_id"]
                and req_dept == grant["department_id"]
            )
        if scope_type == ScopeType.ASSIGNED_RESOURCE.value:
            if resource is None:
                return False
            uid_str = str(subject.user_id)
            assigned_strs = {str(x) for x in resource.assigned_user_ids}
            return (
                (resource.owner_user_id is not None and str(resource.owner_user_id) == uid_str)
                or uid_str in assigned_strs
            )
        if scope_type == ScopeType.USER_SPECIFIC.value:
            target_owner = grant.get("owner_user_id") or str(subject.user_id)
            if resource is not None and resource.owner_user_id is not None:
                return str(resource.owner_user_id) == target_owner
            return True
        return False

    async def _persist_decision_and_audit(
        self,
        session: AsyncSession,
        *,
        decision_id: UUID,
        decision: AuthorizationDecision,
        subject: EvaluateSubjectInput,
        caller_service: str,
        permission_code: str,
        resource: EvaluateResourceInput | None,
        perm_meta: Permission | None,
    ) -> None:
        """Fail closed (`503 AUDIT_PERSISTENCE_FAILED`) if mandatory security/audit decision cannot persist."""
        is_mandatory_audit = (
            decision.decision == "deny"
            or decision.break_glass_id is not None
            or permission_code.startswith("platform:")
            or bool(perm_meta and perm_meta.is_sensitive)
            or self.settings.AUTHZ_LOG_ROUTINE_ALLOWS
            or any(permission_code.startswith(p) for p in _ROUTINE_AUDIT_PREFIXES)
        )
        if not is_mandatory_audit:
            return

        corr = get_correlation_id() or None
        try:
            log_row = DecisionLog(
                decision_id=decision_id,
                correlation_id=corr,
                tenant_id=subject.tenant_id,
                branch_id=resource.branch_id if (resource and resource.branch_id) else subject.branch_id,
                user_id=subject.user_id,
                caller_service=caller_service,
                permission_code=permission_code,
                resource_type=resource.type if resource else "unspecified",
                resource_id=resource.id if resource else None,
                decision=DecisionOutcome(decision.decision),
                reason_code=decision.reason_code,
                policy_version=decision.policy_version,
                matched_rule_ids=[str(u) for u in decision.matched_rule_ids],
                break_glass_id=decision.break_glass_id,
                obligations=decision.obligations,
                created_at=datetime.now(UTC),
            )
            session.add(log_row)
            if decision.decision == "deny" or decision.break_glass_id is not None:
                event_type = (
                    "authorization.break_glass.accessed.v1"
                    if decision.break_glass_id is not None
                    else "authorization.access.denied.v1"
                )
                session.add(
                    build_outbox_record(
                        AuthzOutboxEvent,
                        event_name=event_type,
                        tenant_id=subject.tenant_id,
                        correlation_id=corr,
                        payload={
                            "decision_id": str(decision_id),
                            "tenant_id": str(subject.tenant_id) if subject.tenant_id else None,
                            "user_id": str(subject.user_id) if subject.user_id else None,
                            "caller_service": caller_service,
                            "permission_code": permission_code,
                            "reason_code": decision.reason_code,
                            "break_glass_id": str(decision.break_glass_id) if decision.break_glass_id else None,
                        },
                    )
                )
            await session.flush()
        except SQLAlchemyError as exc:
            logger.error("Mandatory authorization audit persistence failed; failing closed", extra={"error_type": type(exc).__name__})
            raise ServiceUnavailableException(
                "Authorization audit persistence failed; access denied.",
                error_code="AUDIT_PERSISTENCE_FAILED",
            ) from exc

    async def evaluate_single(
        self,
        session: AsyncSession,
        *,
        caller: ActorContext,
        payload: EvaluateRequest,
        resource_assertion_token: str | None = None,
    ) -> AuthorizationDecision:
        """Execute deterministic 8-step Deny-Overrides PDP evaluation."""
        subject = payload.subject
        resource = payload.resource
        permission_code = payload.action.strip().lower()
        caller_service = caller.service_name or "unknown"

        # Bind subject strictly to verified X-Actor-Assertion whenever caller provides user actor assertion.
        if caller.actor_type == "user" and caller.user_id is not None:
            if (
                subject.user_id != caller.user_id
                or subject.tenant_id != caller.tenant_id
                or subject.branch_id != caller.branch_id
                or not set(subject.amr).issubset(set(caller.amr))
            ):
                raise ForbiddenException(
                    "Evaluated subject does not match verified ActorAssertion context.",
                    error_code="ACTOR_CONTEXT_MISMATCH",
                )

        # Verify caller service namespace & C1/D2 cryptographic resource attribute authority + replay protection
        res_claims = self._validate_caller_authority(
            caller=caller,
            permission_code=permission_code,
            resource=resource,
            resource_assertion_token=resource_assertion_token,
        )
        await self._enforce_resource_assertion_replay(res_claims)

        # Look up permission metadata (safe default fail-closed if unknown permission in catalogue)
        perm_stmt = select(Permission).where(
            func.lower(Permission.code) == permission_code,
            or_(
                Permission.tenant_id.is_(None),
                Permission.tenant_id == subject.tenant_id if subject.tenant_id else False,
            ),
        )
        perm_meta = (await session.execute(perm_stmt)).scalar_one_or_none()

        decision_id = uuid.uuid4()

        async def _finish(
            outcome: str,
            reason_code: str,
            *,
            policy_version: int = 1,
            matched_rules: list[UUID] | None = None,
            break_glass_id: UUID | None = None,
            obligations: dict[str, Any] | None = None,
        ) -> AuthorizationDecision:
            dec = AuthorizationDecision(
                allowed=(outcome == "allow"),
                decision="allow" if outcome == "allow" else "deny",
                reason_code=reason_code,
                policy_version=policy_version,
                matched_rule_ids=tuple(matched_rules or ()),
                break_glass_id=break_glass_id,
                obligations=obligations or {},
            )
            await self._persist_decision_and_audit(
                session,
                decision_id=decision_id,
                decision=dec,
                subject=subject,
                caller_service=caller_service,
                permission_code=permission_code,
                resource=resource,
                perm_meta=perm_meta,
            )
            return dec

        # Step 1: Subject identity validation
        if subject.user_id is None or subject.actor_type != "user":
            return await _finish("deny", "UNAUTHENTICATED_SUBJECT")

        # Step 2: Hard Tenant & Branch Boundary (NEVER overridable by Break-Glass)
        if resource is not None:
            if subject.tenant_id is not None and resource.tenant_id is not None and resource.tenant_id != subject.tenant_id:
                return await _finish("deny", "CROSS_TENANT_DENIED")
            if subject.tenant_id is None and resource.tenant_id is not None and not permission_code.startswith("platform:"):
                return await _finish("deny", "TENANT_CONTEXT_REQUIRED")
            if subject.branch_id is not None and resource.branch_id is not None and resource.branch_id != subject.branch_id:
                return await _finish("deny", "CROSS_BRANCH_DENIED")

        # Fail closed if Redis down or snapshot corrupt
        snap = await self._get_or_load_snapshot(session, tenant_id=subject.tenant_id, user_id=subject.user_id)
        tv = snap.tenant_version

        if snap.is_globally_deactivated:
            return await _finish("deny", "USER_GLOBALLY_DEACTIVATED", policy_version=tv)

        if snap.is_revoked:
            return await _finish("deny", "SUBJECT_REVOKED", policy_version=tv)

        # Platform boundary check
        if perm_meta is not None and perm_meta.is_platform_only and subject.tenant_id is not None:
            return await _finish("deny", "PLATFORM_ONLY_PERMISSION", policy_version=tv)

        # Step 3: User Explicit Deny (never overridable by Break-Glass)
        if permission_code in snap.denied_permission_codes:
            return await _finish("deny", "EXPLICIT_USER_DENY", policy_version=tv)

        # Build ABAC runtime evaluation environment
        temporal = build_temporal_context()
        env = {
            "subject": {
                "user_id": str(subject.user_id),
                "tenant_id": str(subject.tenant_id) if subject.tenant_id else None,
                "branch_id": str(subject.branch_id) if subject.branch_id else None,
                "roles": snap.role_codes,
                "amr": list(subject.amr),
            },
            "resource": {
                "type": resource.type if resource else None,
                "id": resource.id if resource else None,
                "tenant_id": str(resource.tenant_id) if (resource and resource.tenant_id) else None,
                "branch_id": str(resource.branch_id) if (resource and resource.branch_id) else None,
                "department_id": str(resource.department_id) if (resource and resource.department_id) else None,
                "owner_user_id": str(resource.owner_user_id) if (resource and resource.owner_user_id) else None,
                "assigned_user_ids": [str(u) for u in resource.assigned_user_ids] if resource else [],
                "created_by": str(resource.created_by) if (resource and resource.created_by) else None,
                "classification": resource.classification if resource else "internal",
                "status": resource.status if resource else None,
            },
            "action": {"permission": permission_code},
            "context": {**temporal, **payload.context},
        }

        # Load active ABAC policies (global defaults + tenant rules)
        abac_filter = (
            or_(AbacPolicy.tenant_id.is_(None), AbacPolicy.tenant_id == subject.tenant_id)
            if subject.tenant_id is not None
            else AbacPolicy.tenant_id.is_(None)
        )
        policies = (
            await session.execute(
                select(AbacPolicy)
                .where(abac_filter, AbacPolicy.is_active.is_(True))
                .order_by(AbacPolicy.priority.asc())
            )
        ).scalars().all()
        res_type = resource.type if resource else "*"
        matching_policies = [
            p
            for p in policies
            if permission_matches_pattern(permission_code, p.permission_pattern)
            and (p.resource_type in ("*", res_type))
        ]

        # Step 4: ABAC Explicit DENY (wins over roles AND break-glass)
        for pol in matching_policies:
            if pol.effect == PolicyEffect.DENY and evaluate_abac_ast(pol.condition_ast, env):
                return await _finish(
                    "deny",
                    "ABAC_EXPLICIT_DENY",
                    policy_version=tv,
                    matched_rules=[pol.id],
                    obligations={"matched_codes": [pol.code]},
                )

        # Step 5: Dynamic Separation of Duties (wins over roles AND break-glass)
        if resource is not None and resource.created_by is not None and resource.created_by == subject.user_id:
            sod_filter = (
                or_(SoDRule.tenant_id.is_(None), SoDRule.tenant_id == subject.tenant_id)
                if subject.tenant_id is not None
                else SoDRule.tenant_id.is_(None)
            )
            dyn_sods = (
                await session.execute(
                    select(SoDRule).where(
                        sod_filter,
                        SoDRule.is_active.is_(True),
                        SoDRule.rule_type == SoDRuleType.DYNAMIC_SAME_ACTOR,
                    )
                )
            ).scalars().all()
            for sod in dyn_sods:
                if sod.permission_code and sod.permission_code.lower() == permission_code:
                    return await _finish(
                        "deny",
                        "DYNAMIC_SOD_VIOLATION",
                        policy_version=tv,
                        matched_rules=[sod.id],
                        obligations={"matched_codes": [sod.code]},
                    )

        # Step 6: MFA step-up assurance check (never bypassed by Break-Glass)
        if perm_meta is not None and perm_meta.requires_mfa and "mfa" not in subject.amr:
            return await _finish("deny", "MFA_REQUIRED", policy_version=tv)

        if perm_meta is None:
            return await _finish("deny", "UNKNOWN_PERMISSION", policy_version=tv)

        # Step 7: RBAC Scope-Resolved Evaluation + Break-Glass Clinical Emergency Path
        matched_rbac = False
        matched_role_ids: list[UUID] = []
        matched_role_codes: list[str] = []
        allow_platform_target_tenant = bool(perm_meta.is_platform_only and permission_code.startswith("platform:"))
        for grant in snap.scoped_grants:
            if permission_code in grant["permissions"] and self._grant_matches_scope(
                grant,
                subject,
                resource,
                allow_platform_target_tenant=allow_platform_target_tenant,
            ):
                matched_rbac = True
                rid_uuid = UUID(grant["role_id"])
                if rid_uuid not in matched_role_ids:
                    matched_role_ids.append(rid_uuid)
                    matched_role_codes.append(grant["role_code"])

        active_bg_id: UUID | None = None
        if not matched_rbac:
            # Check Break-Glass override eligibility ONLY when Steps 2-6 passed!
            if perm_meta.break_glass_eligible and snap.active_break_glass:
                if (
                    resource is None
                    or not (resource.id and resource.id.strip())
                    or subject.tenant_id is None
                    or resource.tenant_id is None
                    or resource.tenant_id != subject.tenant_id
                ):
                    return await _finish("deny", "BREAK_GLASS_RESOURCE_REQUIRED", policy_version=tv)
                for bg in snap.active_break_glass:
                    # Reject wildcard target resource types unconditionally (defense-in-depth).
                    if not bg["target_resource_type"] or bg["target_resource_type"] == "*":
                        continue
                    # Enforce branch boundary if break-glass is branch-bound
                    if bg["branch_id"] is not None:
                        req_branch = str(resource.branch_id) if resource.branch_id else (str(subject.branch_id) if subject.branch_id else None)
                        if req_branch != bg["branch_id"]:
                            continue
                    if bg["target_resource_type"] != resource.type:
                        continue
                    if bg["target_resource_id"] is not None and resource.id != bg["target_resource_id"]:
                        continue
                    active_bg_id = UUID(bg["id"])
                    break
            if active_bg_id is None:
                return await _finish("deny", "PERMISSION_DENIED", policy_version=tv)

        # Step 8: Mandatory ABAC ALLOW constraints (all applicable `effect='allow' AND is_mandatory=True` must evaluate True)
        mandatory_allow_rules = [p for p in matching_policies if p.effect == PolicyEffect.ALLOW and p.is_mandatory]
        for pol in mandatory_allow_rules:
            if not evaluate_abac_ast(pol.condition_ast, env):
                return await _finish(
                    "deny",
                    "ABAC_MANDATORY_CONDITION_FAILED",
                    policy_version=tv,
                    matched_rules=[pol.id],
                    obligations={"matched_codes": [pol.code]},
                )

        if active_bg_id is not None:
            return await _finish(
                "allow",
                "BREAK_GLASS_ALLOW",
                policy_version=tv,
                matched_rules=[active_bg_id],
                break_glass_id=active_bg_id,
                obligations={"audit_level": "critical_break_glass"},
            )

        return await _finish(
            "allow",
            "RBAC_ALLOW",
            policy_version=tv,
            matched_rules=matched_role_ids,
            obligations={"matched_codes": matched_role_codes},
        )

    async def evaluate_batch(
        self,
        session: AsyncSession,
        *,
        caller: ActorContext,
        payload: BatchEvaluateRequest,
        resource_assertion_token: str | None = None,
    ) -> BatchEvaluateResponse:
        if len(payload.items) > 50:
            raise ValidationException("Batch evaluation accepts at most 50 items.")
        results: list[AuthorizationDecision] = []
        for item in payload.items:
            dec = await self.evaluate_single(
                session,
                caller=caller,
                payload=EvaluateRequest(
                    subject=payload.subject,
                    action=item.action,
                    resource=item.resource,
                    context=item.context,
                ),
                resource_assertion_token=item.resource_assertion or resource_assertion_token,
            )
            results.append(dec)
        return BatchEvaluateResponse(results=results)

    # ------------------------------------------------------------------
    # PAP Authorization Helper (Self-Enforcing Admin Endpoints)
    # ------------------------------------------------------------------

    async def authorize_pap_action(
        self,
        *,
        actor: ActorContext,
        permission_code: str,
        resource_type: str,
        resource_id: str | None = None,
        branch_id: UUID | None = None,
        created_by: UUID | None = None,
    ) -> AuthorizationDecision:
        """Evaluate PAP caller via authoritative `internal_db_manager` session before permitting admin CRUD."""
        async with self.internal_db_manager.session(
            tenant_id=actor.tenant_id,
            user_id=actor.user_id,
            internal_service=True,
        ) as pdp_session:
            req = EvaluateRequest(
                subject=EvaluateSubjectInput(
                    user_id=actor.user_id,
                    session_id=actor.session_id,
                    actor_type=actor.actor_type,
                    tenant_id=actor.tenant_id,
                    branch_id=actor.branch_id,
                    amr=list(actor.amr),
                ),
                action=permission_code,
                resource=EvaluateResourceInput(
                    type=resource_type,
                    id=resource_id,
                    tenant_id=actor.tenant_id,
                    branch_id=branch_id or actor.branch_id,
                    created_by=created_by,
                ),
            )
            internal_caller = ActorContext(
                actor_type="service",
                service_name="authorization",
                tenant_id=actor.tenant_id,
                user_id=actor.user_id,
            )
            dec = await self.evaluate_single(pdp_session, caller=internal_caller, payload=req)
            await pdp_session.commit()
        if dec.decision != "allow":
            raise ForbiddenException(
                f"Access denied for '{permission_code}' ({dec.reason_code}).",
                error_code=dec.reason_code,
            )
        return dec

    # ------------------------------------------------------------------
    # Subject Self-Inspection & Permission Catalogue
    # ------------------------------------------------------------------

    async def get_my_permissions(
        self,
        *,
        actor: ActorContext,
    ) -> MyPermissionsResponse:
        if actor.user_id is None:
            raise UnauthenticatedException("Authenticated user required.")
        async with self.internal_db_manager.session(
            tenant_id=actor.tenant_id,
            user_id=actor.user_id,
            internal_service=True,
        ) as session:
            snap = await self._get_or_load_snapshot(session, tenant_id=actor.tenant_id, user_id=actor.user_id)
            await session.commit()
        deny_set = set(snap.denied_permission_codes)
        effective_perms = sorted(p for p in snap.permission_codes if p not in deny_set)
        return MyPermissionsResponse(
            user_id=actor.user_id,
            tenant_id=actor.tenant_id,
            branch_id=actor.branch_id,
            roles=snap.role_codes,
            permissions=effective_perms,
            active_break_glass_ids=[UUID(bg["id"]) for bg in snap.active_break_glass],
            policy_version=snap.tenant_version,
        )

    async def list_permissions(self, session: AsyncSession, *, actor: ActorContext) -> list[PermissionPublic]:
        await self.authorize_pap_action(actor=actor, permission_code="authorization:permission:read", resource_type="permission")
        rows = (await session.execute(select(Permission).order_by(Permission.code.asc()))).scalars().all()
        return [
            PermissionPublic(
                id=r.id,
                tenant_id=r.tenant_id,
                code=r.code,
                module=r.module,
                resource=r.resource,
                action=r.action,
                description=r.description,
                is_system=r.is_system,
                is_inheritable=r.is_inheritable,
                is_platform_only=r.is_platform_only,
                requires_mfa=r.requires_mfa,
                is_sensitive=r.is_sensitive,
                break_glass_eligible=r.break_glass_eligible,
            )
            for r in rows
        ]

    async def create_custom_permission(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        payload: CustomPermissionCreateRequest,
    ) -> PermissionPublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required for custom permissions.")
        await self.authorize_pap_action(actor=actor, permission_code="authorization:permission:create", resource_type="permission")

        # Mandatory tenant-scoped namespace prefix prevents hijacking system/service namespaces!
        tenant_ns = f"tenant_{actor.tenant_id.hex[:8]}"
        code = f"{tenant_ns}:{payload.resource.lower()}:{payload.action.lower()}"
        existing = (await session.execute(select(Permission).where(func.lower(Permission.code) == code))).scalar_one_or_none()
        if existing is not None:
            raise ConflictException(f"Permission '{code}' already exists.")

        perm = Permission(
            tenant_id=actor.tenant_id,
            code=code,
            module=tenant_ns,
            resource=payload.resource.lower(),
            action=payload.action.lower(),
            description=payload.description,
            is_system=False,
            is_inheritable=payload.is_inheritable,
            is_platform_only=False,
            requires_mfa=payload.requires_mfa,
            is_sensitive=payload.is_sensitive,
            break_glass_eligible=False,
        )
        session.add(perm)
        await session.flush()
        await session.commit()
        return PermissionPublic(
            id=perm.id,
            tenant_id=perm.tenant_id,
            code=perm.code,
            module=perm.module,
            resource=perm.resource,
            action=perm.action,
            description=perm.description,
            is_system=perm.is_system,
            is_inheritable=perm.is_inheritable,
            is_platform_only=perm.is_platform_only,
            requires_mfa=perm.requires_mfa,
            is_sensitive=perm.is_sensitive,
            break_glass_eligible=perm.break_glass_eligible,
        )

    async def sync_permissions_internal(
        self,
        session: AsyncSession,
        *,
        caller: ActorContext,
        payload: InternalPermissionSyncRequest,
    ) -> InternalPermissionSyncResponse:
        service_name = caller.service_name or ""
        if service_name not in SERVICE_TRUST_REGISTRY:
            raise ForbiddenException("Untrusted caller service for permission sync.", error_code="CALLER_SERVICE_UNTRUSTED")

        semantics_changed = False
        synced = 0
        for item in payload.permissions:
            mod, res, act = item.code.split(":", 2)
            # A service may register permissions ONLY inside its own module namespace!
            if service_name != "authorization" and mod != service_name:
                raise ForbiddenException(
                    f"Service '{service_name}' cannot register permissions for module '{mod}'.",
                    error_code="NAMESPACE_AUTHORITY_DENIED",
                )
            existing = (await session.execute(select(Permission).where(func.lower(Permission.code) == item.code))).scalar_one_or_none()
            if existing is None:
                session.add(
                    Permission(
                        tenant_id=None,
                        code=item.code,
                        module=mod,
                        resource=res,
                        action=act,
                        description=item.description,
                        is_system=True,
                        is_inheritable=item.is_inheritable,
                        is_platform_only=item.is_platform_only,
                        requires_mfa=item.requires_mfa,
                        is_sensitive=item.is_sensitive,
                        break_glass_eligible=item.break_glass_eligible,
                    )
                )
            else:
                if (
                    existing.is_inheritable != item.is_inheritable
                    or existing.is_platform_only != item.is_platform_only
                    or existing.requires_mfa != item.requires_mfa
                    or existing.is_sensitive != item.is_sensitive
                    or existing.break_glass_eligible != item.break_glass_eligible
                ):
                    semantics_changed = True
                existing.description = item.description
                existing.is_inheritable = item.is_inheritable
                existing.is_platform_only = item.is_platform_only
                existing.requires_mfa = item.requires_mfa
                existing.is_sensitive = item.is_sensitive
                existing.break_glass_eligible = item.break_glass_eligible
            synced += 1
        await session.flush()

        updated_pvs: list[tuple[UUID, int]] = []
        stale_markers: dict[str, str] = {}
        if semantics_changed:
            now = datetime.now(UTC)
            pv_rows = (await session.execute(select(PolicyVersion).with_for_update())).scalars().all()
            stale_markers = await self._pre_stamp_stale_keys(keys=[_tver_key(pv.tenant_id) for pv in pv_rows])
            for pv in pv_rows:
                pv.version += 1
                pv.invalidation_pending = True
                pv.updated_at = now
                updated_pvs.append((pv.tenant_id, pv.version))
            await session.flush()

        await session.commit()

        if updated_pvs:
            try:
                await self._advance_redis_versions(
                    tenant_versions={
                        tid: (ver, stale_markers.get(_tver_key(tid), "")) for tid, ver in updated_pvs
                    }
                )
                async with self.internal_db_manager.session(internal_service=True) as clr_sess:
                    for tid, committed_tv in updated_pvs:
                        pv_c = await self._ensure_policy_version_row(clr_sess, tid, lock=True)
                        if pv_c.version == committed_tv:
                            pv_c.invalidation_pending = False
                    await clr_sess.commit()
            except (ServiceUnavailableException, RedisError, OSError, TimeoutError) as exc:
                logger.warning(
                    "Post-commit Redis invalidation failed during permission sync; invalidation_pending remains active",
                    extra={"error_type": type(exc).__name__},
                )
        return InternalPermissionSyncResponse(synced_count=synced, module=service_name)

    # ------------------------------------------------------------------
    # Role Management & Delegation Ceiling Enforcement (PRD §4.3)
    # ------------------------------------------------------------------

    async def _load_role_public(self, session: AsyncSession, role: Role) -> RolePublic:
        rp_rows = (
            await session.execute(
                select(Permission.code)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .where(RolePermission.role_id == role.id)
                .order_by(Permission.code.asc())
            )
        ).scalars().all()
        parent_ids = (
            await session.execute(
                select(RoleHierarchy.parent_role_id).where(RoleHierarchy.child_role_id == role.id)
            )
        ).scalars().all()
        return RolePublic(
            id=role.id,
            tenant_id=role.tenant_id,
            code=role.code,
            name=role.name,
            description=role.description,
            role_category=role.role_category,
            status=role.status,
            is_immutable=role.is_immutable,
            is_tenant_template=role.is_tenant_template,
            permission_codes=list(rp_rows),
            parent_role_ids=list(parent_ids),
            created_at=role.created_at,
        )

    @staticmethod
    def _grant_covers_delegation_scope(
        grant: dict[str, Any],
        *,
        actor_user_id: UUID,
        target_scope_type: ScopeType,
        target_branch_id: UUID | None = None,
        target_department_id: UUID | None = None,
        target_owner_user_id: UUID | None = None,
    ) -> bool:
        """Verify grantor's scoped grant genuinely covers target delegation scope (C4)."""
        g_scope = str(grant.get("scope_type", ""))
        g_branch = grant.get("branch_id")
        g_dept = grant.get("department_id")
        g_owner = grant.get("owner_user_id")

        if g_scope == ScopeType.TENANT.value:
            return True

        if g_scope == ScopeType.BRANCH.value:
            if not g_branch or target_scope_type in (ScopeType.TENANT, ScopeType.PLATFORM):
                return False
            return target_branch_id is not None and str(target_branch_id) == str(g_branch)

        if g_scope == ScopeType.DEPARTMENT.value:
            if not g_branch or not g_dept or target_scope_type not in (
                ScopeType.DEPARTMENT,
                ScopeType.USER_SPECIFIC,
                ScopeType.ASSIGNED_RESOURCE,
            ):
                return False
            return (
                target_branch_id is not None
                and str(target_branch_id) == str(g_branch)
                and target_department_id is not None
                and str(target_department_id) == str(g_dept)
            )

        if g_scope == ScopeType.USER_SPECIFIC.value:
            if target_scope_type != ScopeType.USER_SPECIFIC:
                return False
            expected_owner = str(g_owner or actor_user_id)
            if target_owner_user_id is None or str(target_owner_user_id) != expected_owner:
                return False
            if g_branch is not None and str(target_branch_id) != str(g_branch):
                return False
            return True

        # `assigned_resource` or `platform` grants never authorize tenant RBAC delegation across others' scope.
        return False

    async def _get_actor_delegable_permissions_for_scope(
        self,
        *,
        actor: ActorContext,
        target_scope_type: ScopeType,
        target_branch_id: UUID | None = None,
        target_department_id: UUID | None = None,
        target_owner_user_id: UUID | None = None,
    ) -> set[str]:
        if actor.user_id is None:
            return set()
        async with self.internal_db_manager.session(
            tenant_id=actor.tenant_id,
            user_id=actor.user_id,
            internal_service=True,
        ) as session:
            snap = await self._get_or_load_snapshot(session, tenant_id=actor.tenant_id, user_id=actor.user_id)
            await session.commit()
        deny_set = set(snap.denied_permission_codes)
        covered: set[str] = set()
        for grant in snap.scoped_grants:
            if self._grant_covers_delegation_scope(
                grant,
                actor_user_id=actor.user_id,
                target_scope_type=target_scope_type,
                target_branch_id=target_branch_id,
                target_department_id=target_department_id,
                target_owner_user_id=target_owner_user_id,
            ):
                covered.update(str(p).lower() for p in grant.get("permissions", ()))
        return covered - deny_set

    async def _collect_role_hierarchy_ancestors(
        self,
        session: AsyncSession,
        *,
        target_role_id: UUID | None,
        parent_role_ids: list[UUID],
        tenant_id: UUID,
        max_depth: int = 4,
        lock: bool = False,
        require_active_direct_parents: bool = True,
    ) -> list[Role]:
        """Validate cycle freedom and max depth (`<= max_depth`) across active role inheritance, returning ancestors."""
        unique_parents = list(dict.fromkeys(parent_role_ids))
        if target_role_id is not None and target_role_id in unique_parents:
            raise ConflictException(
                "Role inheritance cycle detected.",
                error_code="ROLE_HIERARCHY_CYCLE",
            )

        roles_stmt = select(Role).where(
            Role.deleted_at.is_(None),
            Role.status == RoleStatus.ACTIVE,
            or_(Role.tenant_id.is_(None), Role.tenant_id == tenant_id),
        )
        all_roles = (await session.execute(roles_stmt)).scalars().all()
        if lock:
            # Lock only mutable tenant custom roles under `FOR SHARE` (`roles_runtime_update`
            # intentionally rejects `FOR UPDATE` RLS on immutable `tenant_id IS NULL` rows).
            await session.execute(
                select(Role.id)
                .where(
                    Role.tenant_id == tenant_id,
                    Role.is_immutable.is_(False),
                    Role.deleted_at.is_(None),
                )
                .with_for_update(read=True)
            )
        role_map = {r.id: r for r in all_roles}

        for pid in unique_parents:
            pr = role_map.get(pid)
            if pr is None:
                if require_active_direct_parents:
                    raise ValidationException("One or more parent roles do not exist or are inactive in tenant/system scope.")
                continue
            if pr.role_category == RoleCategory.PLATFORM:
                raise ForbiddenException("Cannot inherit from platform roles.", error_code="DELEGATION_CEILING_EXCEEDED")

        hier_stmt = select(RoleHierarchy).where(
            or_(RoleHierarchy.tenant_id.is_(None), RoleHierarchy.tenant_id == tenant_id)
        )
        hier_rows = (await session.execute(hier_stmt)).scalars().all()
        if lock:
            await session.execute(
                select(RoleHierarchy.id).where(RoleHierarchy.tenant_id == tenant_id).with_for_update(read=True)
            )
        parents_of: dict[UUID, list[UUID]] = {}
        children_of: dict[UUID, list[UUID]] = {}
        for h in hier_rows:
            if target_role_id is not None and h.child_role_id == target_role_id:
                continue
            parents_of.setdefault(h.child_role_id, []).append(h.parent_role_id)
            children_of.setdefault(h.parent_role_id, []).append(h.child_role_id)
        if target_role_id is not None:
            parents_of[target_role_id] = list(unique_parents)
            for pid in unique_parents:
                children_of.setdefault(pid, []).append(target_role_id)

        ancestor_ids: list[UUID] = []
        seen_ancestors: set[UUID] = set()
        visiting: set[UUID] = {target_role_id} if target_role_id is not None else set()

        def _upward_depth(node: UUID) -> int:
            if node in visiting:
                raise ConflictException(
                    "Role inheritance cycle detected.",
                    error_code="ROLE_HIERARCHY_CYCLE",
                )
            if node not in seen_ancestors:
                seen_ancestors.add(node)
                ancestor_ids.append(node)
            visiting.add(node)
            max_p_depth = 0
            for pid in parents_of.get(node, ()):
                if pid not in role_map:
                    continue
                d = 1 + _upward_depth(pid)
                if d > max_p_depth:
                    max_p_depth = d
            visiting.remove(node)
            return max_p_depth

        max_upward = 0
        for pid in unique_parents:
            d = 1 + _upward_depth(pid)
            if d > max_upward:
                max_upward = d

        max_downward = 0
        if target_role_id is not None:
            down_visiting: set[UUID] = set()

            def _downward_depth(node: UUID) -> int:
                if node in down_visiting:
                    raise ConflictException("Role inheritance cycle detected.", error_code="ROLE_HIERARCHY_CYCLE")
                down_visiting.add(node)
                deepest = 0
                for cid in children_of.get(node, ()):
                    if cid == node:
                        raise ConflictException("Role inheritance cycle detected.", error_code="ROLE_HIERARCHY_CYCLE")
                    d = 1 + _downward_depth(cid)
                    if d > deepest:
                        deepest = d
                down_visiting.remove(node)
                return deepest

            max_downward = _downward_depth(target_role_id)

        if max_upward + max_downward > max_depth:
            raise ValidationException(
                f"Role inheritance depth cannot exceed {max_depth} levels.",
                error_code="ROLE_HIERARCHY_DEPTH_EXCEEDED",
            )

        return [role_map[aid] for aid in ancestor_ids if aid in role_map]

    async def _resolve_role_effective_permissions(
        self,
        session: AsyncSession,
        *,
        role_id: UUID | None,
        direct_permission_codes: list[str] | None,
        parent_role_ids: list[UUID] | None,
        tenant_id: UUID,
        max_depth: int = 4,
        lock: bool = False,
    ) -> tuple[list[Permission], list[str]]:
        """Resolve validated direct Permission rows and ALL transitive effective permission codes."""
        if direct_permission_codes is not None:
            norm_codes = sorted({c.strip().lower() for c in direct_permission_codes if c.strip()})
            direct_perms: list[Permission] = []
            if norm_codes:
                rows = (
                    await session.execute(
                        select(Permission).where(func.lower(Permission.code).in_(norm_codes))
                    )
                ).scalars().all()
                by_code = {r.code.lower(): r for r in rows}
                missing = [c for c in norm_codes if c not in by_code]
                if missing:
                    raise ValidationException(f"Unknown permission code(s): {', '.join(missing)}")
                for code in norm_codes:
                    p = by_code[code]
                    if p.is_platform_only or p.tenant_id not in (None, tenant_id):
                        raise ForbiddenException(
                            f"Permission '{code}' is outside tenant delegation authority.",
                            error_code="DELEGATION_CEILING_EXCEEDED",
                        )
                    direct_perms.append(p)
        elif role_id is not None:
            rp_stmt = (
                select(Permission)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .where(RolePermission.role_id == role_id)
            )
            direct_perms = list((await session.execute(rp_stmt)).scalars().all())
            for p in direct_perms:
                if p.is_platform_only or p.tenant_id not in (None, tenant_id):
                    raise ForbiddenException(
                        f"Permission '{p.code}' is outside tenant delegation authority.",
                        error_code="DELEGATION_CEILING_EXCEEDED",
                    )
        else:
            direct_perms = []

        if parent_role_ids is not None:
            effective_parent_ids = list(dict.fromkeys(parent_role_ids))
        elif role_id is not None:
            rh_stmt = select(RoleHierarchy.parent_role_id).where(RoleHierarchy.child_role_id == role_id)
            effective_parent_ids = list((await session.execute(rh_stmt)).scalars().all())
            if lock:
                await session.execute(
                    select(RoleHierarchy.id)
                    .where(RoleHierarchy.tenant_id == tenant_id, RoleHierarchy.child_role_id == role_id)
                    .with_for_update(read=True)
                )
        else:
            effective_parent_ids = []

        effective_codes: set[str] = {p.code.lower() for p in direct_perms}
        if effective_parent_ids:
            ancestors = await self._collect_role_hierarchy_ancestors(
                session,
                target_role_id=role_id,
                parent_role_ids=effective_parent_ids,
                tenant_id=tenant_id,
                max_depth=max_depth,
                lock=lock,
                require_active_direct_parents=(parent_role_ids is not None),
            )
            anc_ids = [r.id for r in ancestors]
            if anc_ids:
                anc_perms = (
                    await session.execute(
                        select(Permission)
                        .join(RolePermission, RolePermission.permission_id == Permission.id)
                        .where(
                            RolePermission.role_id.in_(anc_ids),
                            Permission.is_inheritable.is_(True),
                        )
                    )
                ).scalars().all()
                for anc_p in anc_perms:
                    if anc_p.is_platform_only or anc_p.tenant_id not in (None, tenant_id):
                        raise ForbiddenException(
                            f"Inherited permission '{anc_p.code}' is outside tenant delegation authority.",
                            error_code="DELEGATION_CEILING_EXCEEDED",
                        )
                    effective_codes.add(anc_p.code.lower())

        return direct_perms, sorted(effective_codes)

    async def _validate_delegation_ceiling_for_permissions(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        requested_codes: list[str] | None,
        parent_role_ids: list[UUID] | None,
        tenant_id: UUID,
        role_id: UUID | None = None,
        target_scope_type: ScopeType = ScopeType.TENANT,
        target_branch_id: UUID | None = None,
        target_department_id: UUID | None = None,
        target_owner_user_id: UUID | None = None,
        lock: bool = False,
    ) -> list[Permission]:
        caller_perms = await self._get_actor_delegable_permissions_for_scope(
            actor=actor,
            target_scope_type=target_scope_type,
            target_branch_id=target_branch_id,
            target_department_id=target_department_id,
            target_owner_user_id=target_owner_user_id,
        )
        resolved_perms, effective_codes = await self._resolve_role_effective_permissions(
            session,
            role_id=role_id,
            direct_permission_codes=requested_codes,
            parent_role_ids=parent_role_ids,
            tenant_id=tenant_id,
            lock=lock,
        )
        for code in effective_codes:
            if code not in caller_perms:
                raise ForbiddenException(
                    f"Delegation ceiling exceeded for target scope: caller lacks '{code}'.",
                    error_code="DELEGATION_CEILING_EXCEEDED",
                )
        return resolved_perms

    async def list_roles(self, session: AsyncSession, *, actor: ActorContext) -> list[RolePublic]:
        await self.authorize_pap_action(actor=actor, permission_code="authorization:role:read", resource_type="role")
        rows = (
            await session.execute(
                select(Role).where(Role.deleted_at.is_(None)).order_by(Role.code.asc())
            )
        ).scalars().all()
        return [await self._load_role_public(session, r) for r in rows]

    async def create_role(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        payload: RoleCreateRequest,
    ) -> RolePublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(actor=actor, permission_code="authorization:role:create", resource_type="role")
        if payload.role_category in (RoleCategory.SYSTEM, RoleCategory.PLATFORM):
            raise ForbiddenException(
                "Tenant administrators cannot create system or platform roles.",
                error_code="PROTECTED_ROLE_ASSIGNMENT_FORBIDDEN",
            )

        count_stmt = select(func.count(Role.id)).where(
            Role.tenant_id == actor.tenant_id,
            Role.deleted_at.is_(None),
        )
        current_count = int((await session.execute(count_stmt)).scalar_one() or 0)
        if current_count >= self.settings.AUTHZ_MAX_CUSTOM_ROLES_PER_TENANT:
            raise ConflictException("Maximum custom role limit reached for hospital tenant.")

        role_target_scope = (
            ScopeType.BRANCH
            if (payload.role_category == RoleCategory.BRANCH and actor.branch_id is not None)
            else ScopeType.TENANT
        )
        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id)
        try:
            resolved_perms = await self._validate_delegation_ceiling_for_permissions(
                session,
                actor=actor,
                requested_codes=payload.permission_codes,
                parent_role_ids=payload.parent_role_ids,
                tenant_id=actor.tenant_id,
                target_scope_type=role_target_scope,
                target_branch_id=actor.branch_id if role_target_scope == ScopeType.BRANCH else None,
                lock=True,
            )
            role = Role(
                tenant_id=actor.tenant_id,
                code=payload.code,
                name=payload.name,
                description=payload.description,
                role_category=payload.role_category,
                status=RoleStatus.ACTIVE,
                is_immutable=False,
                is_tenant_template=False,
            )
            session.add(role)
            await session.flush()

            for p in resolved_perms:
                session.add(RolePermission(tenant_id=actor.tenant_id, role_id=role.id, permission_id=p.id))
            for pid in set(payload.parent_role_ids):
                session.add(RoleHierarchy(tenant_id=actor.tenant_id, parent_role_id=pid, child_role_id=role.id))

            session.add(
                build_outbox_record(
                    AuthzOutboxEvent,
                    event_name="authorization.role.created.v1",
                    tenant_id=actor.tenant_id,
                    correlation_id=get_correlation_id() or None,
                    payload={"tenant_id": str(actor.tenant_id), "role_id": str(role.id), "code": role.code},
                )
            )
            await session.flush()
            result = await self._load_role_public(session, role)
            await self._commit_tenant_mutation(session, tenant_id=actor.tenant_id, stale_val=stale_val)
            return result
        except IntegrityError as exc:
            await session.rollback()
            raise ConflictException(f"Role '{payload.code}' already exists in tenant.") from exc

    async def update_role(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        role_id: UUID,
        payload: RoleUpdateRequest,
    ) -> RolePublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(
            actor=actor,
            permission_code="authorization:role:update",
            resource_type="role",
            resource_id=str(role_id),
        )
        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id)
        try:
            role = (
                await session.execute(
                    select(Role).where(Role.id == role_id, Role.deleted_at.is_(None)).with_for_update()
                )
            ).scalar_one_or_none()
            if role is None:
                raise NotFoundException("Role not found.")
            if role.is_immutable or role.role_category in (RoleCategory.SYSTEM, RoleCategory.PLATFORM):
                raise ForbiddenException("System and platform roles are immutable.", error_code="IMMUTABLE_ROLE")

            resolved_perms: list[Permission] | None = None
            if payload.permission_codes is not None or payload.parent_role_ids is not None:
                role_target_scope = (
                    ScopeType.BRANCH
                    if (role.role_category == RoleCategory.BRANCH and actor.branch_id is not None)
                    else ScopeType.TENANT
                )
                resolved_perms = await self._validate_delegation_ceiling_for_permissions(
                    session,
                    actor=actor,
                    requested_codes=payload.permission_codes,
                    parent_role_ids=payload.parent_role_ids,
                    tenant_id=actor.tenant_id,
                    role_id=role.id,
                    target_scope_type=role_target_scope,
                    target_branch_id=actor.branch_id if role_target_scope == ScopeType.BRANCH else None,
                    lock=True,
                )

            if payload.name is not None:
                role.name = payload.name
            if payload.description is not None:
                role.description = payload.description
            if payload.status is not None:
                role.status = payload.status
            if payload.permission_codes is not None and resolved_perms is not None:
                await session.execute(delete(RolePermission).where(RolePermission.role_id == role.id))
                for p in resolved_perms:
                    session.add(RolePermission(tenant_id=actor.tenant_id, role_id=role.id, permission_id=p.id))
            if payload.parent_role_ids is not None:
                await session.execute(delete(RoleHierarchy).where(RoleHierarchy.child_role_id == role.id))
                for pid in set(payload.parent_role_ids):
                    session.add(RoleHierarchy(tenant_id=actor.tenant_id, parent_role_id=pid, child_role_id=role.id))

            session.add(
                build_outbox_record(
                    AuthzOutboxEvent,
                    event_name="authorization.role.updated.v1",
                    tenant_id=actor.tenant_id,
                    correlation_id=get_correlation_id() or None,
                    payload={"tenant_id": str(actor.tenant_id), "role_id": str(role.id)},
                )
            )
            await session.flush()
            result = await self._load_role_public(session, role)
            await self._commit_tenant_mutation(session, tenant_id=actor.tenant_id, stale_val=stale_val)
            return result
        except SQLAlchemyError as exc:
            await session.rollback()
            raise ValidationException(f"Failed updating role: {type(exc).__name__}") from exc

    async def delete_role(self, session: AsyncSession, *, actor: ActorContext, role_id: UUID) -> dict[str, str]:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(
            actor=actor,
            permission_code="authorization:role:delete",
            resource_type="role",
            resource_id=str(role_id),
        )
        role = (
            await session.execute(select(Role).where(Role.id == role_id, Role.deleted_at.is_(None)))
        ).scalar_one_or_none()
        if role is None:
            raise NotFoundException("Role not found.")
        if role.is_immutable or role.role_category in (RoleCategory.SYSTEM, RoleCategory.PLATFORM):
            raise ForbiddenException("System and platform roles cannot be deleted.", error_code="IMMUTABLE_ROLE")

        active_assigns = int(
            (
                await session.execute(
                    select(func.count(RoleAssignment.id)).where(
                        RoleAssignment.role_id == role.id,
                        RoleAssignment.status == AssignmentStatus.ACTIVE,
                    )
                )
            ).scalar_one()
            or 0
        )
        if active_assigns > 0:
            raise ConflictException("Cannot archive role while active assignments exist.")

        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id)
        role.status = RoleStatus.ARCHIVED
        role.deleted_at = datetime.now(UTC)
        await session.flush()
        await self._commit_tenant_mutation(session, tenant_id=actor.tenant_id, stale_val=stale_val)
        return {"status": "archived", "role_id": str(role_id)}

    # ------------------------------------------------------------------
    # Role Assignments, Tenant Scope Verification & Static SoD
    # ------------------------------------------------------------------

    async def _verify_tenant_scope_via_tenant_service(
        self,
        *,
        tenant_id: UUID,
        scope_type: ScopeType,
        branch_id: UUID | None,
        department_id: UUID | None,
        user_id: UUID,
    ) -> None:
        if scope_type in (ScopeType.BRANCH, ScopeType.DEPARTMENT) and branch_id is None:
            raise ValidationException(f"Scope type '{scope_type.value}' requires 'branch_id'.")
        if scope_type == ScopeType.DEPARTMENT and department_id is None:
            raise ValidationException("Scope type 'department' requires 'department_id'.")

        import httpx

        if not self.settings.SERVICE_PRIVATE_KEY_PEM:
            raise ServiceUnavailableException("Service signing key unavailable for tenant scope verification.")

        svc_token = mint_service_token(
            caller_service="authorization",
            target_service="tenant",
            private_key=load_ed25519_private_key(self.settings.SERVICE_PRIVATE_KEY_PEM),
            kid=self.settings.SERVICE_KEY_ID,
            issuer=self.settings.SERVICE_TOKEN_ISSUER,
            ttl_seconds=30,
        )
        url = f"{self.settings.TENANT_SERVICE_URL.rstrip('/')}/internal/v1/tenant/scope/verify"
        headers = {
            SERVICE_TOKEN_HEADER: f"Bearer {svc_token}",
            "X-Correlation-ID": get_correlation_id() or str(uuid.uuid4()),
        }
        body = {
            "tenant_id": str(tenant_id),
            "branch_id": str(branch_id) if branch_id else None,
            "department_id": str(department_id) if department_id else None,
            "user_id": str(user_id),
        }
        try:
            if self.http_client is not None:
                resp = await self.http_client.post(url, json=body, headers=headers)
            else:
                async with httpx.AsyncClient(timeout=3.0) as client:
                    resp = await client.post(url, json=body, headers=headers)
        except httpx.HTTPError as exc:
            raise ServiceUnavailableException(
                "Tenant scope verification unavailable; failing closed.",
                error_code="TENANT_SERVICE_UNAVAILABLE",
            ) from exc

        if resp.status_code >= 500:
            raise ServiceUnavailableException(
                "Tenant service error during scope verification.",
                error_code="TENANT_SERVICE_UNAVAILABLE",
            )
        if resp.status_code != 200:
            raise ValidationException("Tenant scope verification rejected target scope.")
        data = resp.json().get("data") or {}
        if not data.get("valid", False):
            raise ValidationException(
                data.get("reason") or "Target tenant/branch/department/membership scope is invalid or inactive."
            )

    async def _load_assignment_public(self, session: AsyncSession, a: RoleAssignment, role_code: str) -> AssignmentPublic:
        scopes = (
            await session.execute(select(AssignmentScope).where(AssignmentScope.assignment_id == a.id))
        ).scalars().all()
        return AssignmentPublic(
            id=a.id,
            tenant_id=a.tenant_id,
            user_id=a.user_id,
            role_id=a.role_id,
            role_code=role_code,
            scope_type=a.scope_type,
            status=a.status,
            valid_from=a.valid_from,
            valid_until=a.valid_until,
            granted_by=a.granted_by,
            scopes=[
                AssignmentScopePublic(
                    branch_id=s.branch_id,
                    department_id=s.department_id,
                    resource_owner_user_id=s.resource_owner_user_id,
                )
                for s in scopes
            ],
            created_at=a.created_at,
        )

    async def _check_static_sod(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
        user_id: UUID,
        new_role_id: UUID,
        exclude_assignment_id: UUID | None = None,
        lock: bool = False,
    ) -> None:
        stmt = select(RoleAssignment.role_id).where(
            RoleAssignment.tenant_id == tenant_id,
            RoleAssignment.user_id == user_id,
            RoleAssignment.status == AssignmentStatus.ACTIVE,
        )
        if exclude_assignment_id is not None:
            stmt = stmt.where(RoleAssignment.id != exclude_assignment_id)
        if lock:
            stmt = stmt.with_for_update()
        existing_role_ids = set((await session.execute(stmt)).scalars().all())
        rules = (
            await session.execute(
                select(SoDRule).where(
                    or_(SoDRule.tenant_id.is_(None), SoDRule.tenant_id == tenant_id),
                    SoDRule.is_active.is_(True),
                    SoDRule.rule_type == SoDRuleType.STATIC_ROLE_CONFLICT,
                )
            )
        ).scalars().all()
        for rule in rules:
            if not rule.left_role_id or not rule.right_role_id:
                continue
            if (new_role_id == rule.left_role_id and rule.right_role_id in existing_role_ids) or (
                new_role_id == rule.right_role_id and rule.left_role_id in existing_role_ids
            ):
                raise ConflictException(
                    f"Assignment violates Separation of Duties rule '{rule.code}'.",
                    error_code="STATIC_SOD_CONFLICT",
                )

    async def list_assignments(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        user_id: UUID | None = None,
    ) -> list[AssignmentPublic]:
        await self.authorize_pap_action(actor=actor, permission_code="authorization:assignment:read", resource_type="assignment")
        stmt = select(RoleAssignment, Role.code).join(Role, Role.id == RoleAssignment.role_id)
        if user_id is not None:
            stmt = stmt.where(RoleAssignment.user_id == user_id)
        rows = (await session.execute(stmt.order_by(RoleAssignment.created_at.desc()))).all()
        return [await self._load_assignment_public(session, a, code) for a, code in rows]

    async def _lock_and_load_assignable_role(
        self,
        session: AsyncSession,
        *,
        role_id: UUID,
        tenant_id: UUID,
        reactivating: bool = False,
    ) -> Role:
        """Load target role under select RLS, enforce protection rules, and acquire `FOR SHARE` on mutable tenant rows."""
        role = (
            await session.execute(select(Role).where(Role.id == role_id, Role.deleted_at.is_(None)))
        ).scalar_one_or_none()
        if role is None:
            if reactivating:
                raise ValidationException("Cannot reactivate an assignment to an inactive or archived role.")
            raise NotFoundException("Target role not found.")
        if role.status != RoleStatus.ACTIVE:
            msg = (
                "Cannot reactivate an assignment to an inactive or archived role."
                if reactivating
                else "Cannot assign an inactive or archived role."
            )
            raise ValidationException(msg)
        if role.role_category in (RoleCategory.PLATFORM, RoleCategory.SYSTEM):
            verb = "activated" if reactivating else "assigned"
            raise ForbiddenException(
                f"Protected '{role.role_category.value}' role '{role.code}' cannot be {verb} via tenant API.",
                error_code="PROTECTED_ROLE_ASSIGNMENT_FORBIDDEN",
            )
        if role.tenant_id == tenant_id and not role.is_immutable:
            locked = (
                await session.execute(
                    select(Role).where(Role.id == role.id, Role.deleted_at.is_(None)).with_for_update(read=True)
                )
            ).scalar_one_or_none()
            if locked is None or locked.status != RoleStatus.ACTIVE:
                raise ValidationException("Target role became inactive or deleted concurrently.")
            role = locked
        return role

    async def create_assignment(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        payload: RoleAssignmentCreateRequest,
    ) -> AssignmentPublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(
            actor=actor,
            permission_code="authorization:assignment:grant",
            resource_type="assignment",
            branch_id=payload.branch_id,
        )
        if payload.scope_type == ScopeType.PLATFORM:
            raise ForbiddenException("Platform scope assignments require platform endpoints.", error_code="PROTECTED_ROLE_ASSIGNMENT_FORBIDDEN")
        if payload.user_id == actor.user_id:
            raise ForbiddenException(
                "Self-elevation is forbidden: administrators cannot grant new role assignments to themselves.",
                error_code="SELF_ELEVATION_FORBIDDEN",
            )

        valid_from = payload.valid_from or datetime.now(UTC)
        if payload.valid_until is not None and payload.valid_until <= valid_from:
            raise ValidationException("'valid_until' must be strictly after 'valid_from'.")

        # Acquire fence + row locks FIRST (`FOR SHARE` on mutable Role/hierarchy + `FOR UPDATE` on user's assignments)
        # so concurrent `update_role` cannot silently elevate effective permissions after ceiling validation (C4 TOCTOU).
        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id, payload.user_id)
        try:
            role = await self._lock_and_load_assignable_role(
                session,
                role_id=payload.role_id,
                tenant_id=actor.tenant_id,
                reactivating=False,
            )

            await self._validate_delegation_ceiling_for_permissions(
                session,
                actor=actor,
                requested_codes=None,
                parent_role_ids=None,
                tenant_id=actor.tenant_id,
                role_id=role.id,
                target_scope_type=payload.scope_type,
                target_branch_id=payload.branch_id,
                target_department_id=payload.department_id,
                target_owner_user_id=payload.resource_owner_user_id,
                lock=True,
            )

            await self._verify_tenant_scope_via_tenant_service(
                tenant_id=actor.tenant_id,
                scope_type=payload.scope_type,
                branch_id=payload.branch_id,
                department_id=payload.department_id,
                user_id=payload.user_id,
            )

            await self._check_static_sod(
                session,
                tenant_id=actor.tenant_id,
                user_id=payload.user_id,
                new_role_id=role.id,
                lock=True,
            )

            assignment = RoleAssignment(
                tenant_id=actor.tenant_id,
                user_id=payload.user_id,
                role_id=role.id,
                scope_type=payload.scope_type,
                status=AssignmentStatus.ACTIVE,
                valid_from=valid_from,
                valid_until=payload.valid_until,
                granted_by=actor.user_id,
                reason=payload.reason,
                subject_version=1,
            )
            session.add(assignment)
            await session.flush()

            if payload.branch_id or payload.department_id or payload.resource_owner_user_id:
                session.add(
                    AssignmentScope(
                        tenant_id=actor.tenant_id,
                        assignment_id=assignment.id,
                        branch_id=payload.branch_id,
                        department_id=payload.department_id,
                        resource_owner_user_id=payload.resource_owner_user_id,
                    )
                )

            session.add(
                build_outbox_record(
                    AuthzOutboxEvent,
                    event_name="authorization.assignment.granted.v1",
                    tenant_id=actor.tenant_id,
                    correlation_id=get_correlation_id() or None,
                    payload={
                        "tenant_id": str(actor.tenant_id),
                        "user_id": str(payload.user_id),
                        "role_id": str(role.id),
                        "role_code": role.code,
                        "scope_type": payload.scope_type.value,
                    },
                )
            )
            await session.flush()
            result = await self._load_assignment_public(session, assignment, role.code)
            await self._commit_tenant_mutation(
                session,
                tenant_id=actor.tenant_id,
                stale_val=stale_val,
                target_user_id=payload.user_id,
            )
            return result
        except IntegrityError as exc:
            await session.rollback()
            raise ConflictException("Conflicting role assignment.") from exc

    async def update_assignment(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        assignment_id: UUID,
        payload: RoleAssignmentUpdateRequest,
    ) -> AssignmentPublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        row = (
            await session.execute(
                select(RoleAssignment, Role)
                .join(Role, Role.id == RoleAssignment.role_id)
                .where(
                    RoleAssignment.id == assignment_id,
                    RoleAssignment.tenant_id == actor.tenant_id,
                )
            )
        ).first()
        if row is None:
            await self.authorize_pap_action(
                actor=actor,
                permission_code="authorization:assignment:update",
                resource_type="assignment",
                resource_id=str(assignment_id),
            )
            raise NotFoundException("Role assignment not found.")
        assignment, role = row
        scopes = (
            await session.execute(select(AssignmentScope).where(AssignmentScope.assignment_id == assignment.id))
        ).scalars().all()
        scope_branch_id = scopes[0].branch_id if scopes else None
        scope_dept_id = scopes[0].department_id if scopes else None
        scope_owner_id = scopes[0].resource_owner_user_id if scopes else None
        await self.authorize_pap_action(
            actor=actor,
            permission_code="authorization:assignment:update",
            resource_type="assignment",
            resource_id=str(assignment_id),
            branch_id=scope_branch_id,
        )
        if assignment.user_id == actor.user_id and payload.status == AssignmentStatus.ACTIVE:
            raise ForbiddenException("Self-elevation is forbidden.", error_code="SELF_ELEVATION_FORBIDDEN")

        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id, assignment.user_id)
        if payload.status == AssignmentStatus.ACTIVE:
            locked_role = await self._lock_and_load_assignable_role(
                session,
                role_id=role.id,
                tenant_id=actor.tenant_id,
                reactivating=True,
            )
            await self._validate_delegation_ceiling_for_permissions(
                session,
                actor=actor,
                requested_codes=None,
                parent_role_ids=None,
                tenant_id=actor.tenant_id,
                role_id=locked_role.id,
                target_scope_type=assignment.scope_type,
                target_branch_id=scope_branch_id,
                target_department_id=scope_dept_id,
                target_owner_user_id=scope_owner_id,
                lock=True,
            )
            await self._check_static_sod(
                session,
                tenant_id=actor.tenant_id,
                user_id=assignment.user_id,
                new_role_id=locked_role.id,
                exclude_assignment_id=assignment.id,
                lock=True,
            )
            await self._verify_tenant_scope_via_tenant_service(
                tenant_id=actor.tenant_id,
                scope_type=assignment.scope_type,
                branch_id=scope_branch_id,
                department_id=scope_dept_id,
                user_id=assignment.user_id,
            )

        if payload.status is not None:
            assignment.status = payload.status
        if payload.valid_until is not None:
            if payload.valid_until <= assignment.valid_from:
                raise ValidationException("'valid_until' must be after 'valid_from'.")
            assignment.valid_until = payload.valid_until
        if payload.reason is not None:
            assignment.reason = payload.reason
        assignment.subject_version += 1
        await session.flush()
        result = await self._load_assignment_public(session, assignment, role.code)
        await self._commit_tenant_mutation(
            session,
            tenant_id=actor.tenant_id,
            stale_val=stale_val,
            target_user_id=assignment.user_id,
        )
        return result

    async def revoke_assignment(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        assignment_id: UUID,
    ) -> AssignmentPublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(
            actor=actor,
            permission_code="authorization:assignment:revoke",
            resource_type="assignment",
            resource_id=str(assignment_id),
        )
        row = (
            await session.execute(
                select(RoleAssignment, Role.code)
                .join(Role, Role.id == RoleAssignment.role_id)
                .where(RoleAssignment.id == assignment_id)
            )
        ).first()
        if row is None:
            raise NotFoundException("Role assignment not found.")
        assignment, role_code = row

        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id, assignment.user_id)
        assignment.status = AssignmentStatus.REVOKED
        assignment.subject_version += 1
        session.add(
            build_outbox_record(
                AuthzOutboxEvent,
                event_name="authorization.assignment.revoked.v1",
                tenant_id=actor.tenant_id,
                correlation_id=get_correlation_id() or None,
                payload={"tenant_id": str(actor.tenant_id), "user_id": str(assignment.user_id), "role_code": role_code},
            )
        )
        await session.flush()
        result = await self._load_assignment_public(session, assignment, role_code)
        await self._commit_tenant_mutation(
            session,
            tenant_id=actor.tenant_id,
            stale_val=stale_val,
            target_user_id=assignment.user_id,
        )
        return result

    # ------------------------------------------------------------------
    # ABAC Policies & SoD Rule Administration
    # ------------------------------------------------------------------

    @staticmethod
    def _to_policy_public(p: AbacPolicy) -> AbacPolicyPublic:
        return AbacPolicyPublic(
            id=p.id,
            tenant_id=p.tenant_id,
            code=p.code,
            name=p.name,
            description=p.description,
            effect=p.effect,
            permission_pattern=p.permission_pattern,
            resource_type=p.resource_type,
            condition_ast=p.condition_ast,
            priority=p.priority,
            is_mandatory=p.is_mandatory,
            is_protected=p.is_protected,
            is_active=p.is_active,
        )

    async def list_policies(self, session: AsyncSession, *, actor: ActorContext) -> list[AbacPolicyPublic]:
        await self.authorize_pap_action(actor=actor, permission_code="authorization:policy:read", resource_type="abac_policy")
        rows = (await session.execute(select(AbacPolicy).order_by(AbacPolicy.priority.asc()))).scalars().all()
        return [self._to_policy_public(p) for p in rows]

    async def create_policy(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        payload: AbacPolicyCreateRequest,
    ) -> AbacPolicyPublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(actor=actor, permission_code="authorization:policy:manage", resource_type="abac_policy")
        if payload.permission_pattern.startswith("platform:"):
            raise ForbiddenException("Tenant ABAC policies cannot target platform namespaces.", error_code="DELEGATION_CEILING_EXCEEDED")
        validate_abac_ast(payload.condition_ast)

        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id)
        try:
            pol = AbacPolicy(
                tenant_id=actor.tenant_id,
                code=payload.code,
                name=payload.name,
                description=payload.description,
                effect=payload.effect,
                permission_pattern=payload.permission_pattern.lower(),
                resource_type=payload.resource_type,
                condition_ast=payload.condition_ast,
                priority=payload.priority,
                is_mandatory=payload.is_mandatory,
                is_protected=False,
                is_active=True,
            )
            session.add(pol)
            await session.flush()
            result = self._to_policy_public(pol)
            await self._commit_tenant_mutation(session, tenant_id=actor.tenant_id, stale_val=stale_val)
            return result
        except IntegrityError as exc:
            await session.rollback()
            raise ConflictException(f"ABAC policy '{payload.code}' already exists.") from exc

    async def update_policy(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        policy_id: UUID,
        payload: AbacPolicyUpdateRequest,
    ) -> AbacPolicyPublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(
            actor=actor,
            permission_code="authorization:policy:manage",
            resource_type="abac_policy",
            resource_id=str(policy_id),
        )
        pol = (await session.execute(select(AbacPolicy).where(AbacPolicy.id == policy_id))).scalar_one_or_none()
        if pol is None:
            raise NotFoundException("ABAC policy not found.")
        if pol.tenant_id is None or pol.is_protected or pol.is_mandatory:
            if payload.is_active is False or payload.is_mandatory is False or payload.condition_ast is not None:
                raise ForbiddenException(
                    "Mandatory or protected security policies cannot be weakened or disabled.",
                    error_code="PROTECTED_POLICY_IMMUTABLE",
                )
            if pol.tenant_id is None:
                raise ForbiddenException("System ABAC policies cannot be modified.", error_code="PROTECTED_POLICY_IMMUTABLE")

        if payload.condition_ast is not None:
            validate_abac_ast(payload.condition_ast)

        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id)
        if payload.name is not None:
            pol.name = payload.name
        if payload.description is not None:
            pol.description = payload.description
        if payload.condition_ast is not None:
            pol.condition_ast = payload.condition_ast
        if payload.priority is not None:
            pol.priority = payload.priority
        if payload.is_mandatory is not None:
            pol.is_mandatory = payload.is_mandatory
        if payload.is_active is not None:
            pol.is_active = payload.is_active
        await session.flush()
        result = self._to_policy_public(pol)
        await self._commit_tenant_mutation(session, tenant_id=actor.tenant_id, stale_val=stale_val)
        return result

    async def list_sod_rules(self, session: AsyncSession, *, actor: ActorContext) -> list[SoDRulePublic]:
        await self.authorize_pap_action(actor=actor, permission_code="authorization:sod_rule:read", resource_type="sod_rule")
        rows = (await session.execute(select(SoDRule).order_by(SoDRule.code.asc()))).scalars().all()
        return [
            SoDRulePublic(
                id=r.id,
                tenant_id=r.tenant_id,
                code=r.code,
                name=r.name,
                rule_type=r.rule_type,
                left_role_id=r.left_role_id,
                right_role_id=r.right_role_id,
                permission_code=r.permission_code,
                is_mandatory=r.is_mandatory,
                is_active=r.is_active,
            )
            for r in rows
        ]

    async def create_sod_rule(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        payload: SoDRuleCreateRequest,
    ) -> SoDRulePublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(actor=actor, permission_code="authorization:sod_rule:manage", resource_type="sod_rule")
        if payload.rule_type == SoDRuleType.STATIC_ROLE_CONFLICT and (not payload.left_role_id or not payload.right_role_id):
            raise ValidationException("Static role conflict SoD rules require left_role_id and right_role_id.")
        if payload.rule_type == SoDRuleType.DYNAMIC_SAME_ACTOR and not payload.permission_code:
            raise ValidationException("Dynamic SoD rules require permission_code.")

        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id)
        try:
            rule = SoDRule(
                tenant_id=actor.tenant_id,
                code=payload.code,
                name=payload.name,
                rule_type=payload.rule_type,
                left_role_id=payload.left_role_id,
                right_role_id=payload.right_role_id,
                permission_code=payload.permission_code.lower() if payload.permission_code else None,
                is_mandatory=False,
                is_active=True,
            )
            session.add(rule)
            await session.flush()
            result = SoDRulePublic(
                id=rule.id,
                tenant_id=rule.tenant_id,
                code=rule.code,
                name=rule.name,
                rule_type=rule.rule_type,
                left_role_id=rule.left_role_id,
                right_role_id=rule.right_role_id,
                permission_code=rule.permission_code,
                is_mandatory=rule.is_mandatory,
                is_active=rule.is_active,
            )
            await self._commit_tenant_mutation(session, tenant_id=actor.tenant_id, stale_val=stale_val)
            return result
        except IntegrityError as exc:
            await session.rollback()
            raise ConflictException(f"SoD rule '{payload.code}' already exists.") from exc

    async def delete_sod_rule(self, session: AsyncSession, *, actor: ActorContext, rule_id: UUID) -> dict[str, str]:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(actor=actor, permission_code="authorization:sod_rule:manage", resource_type="sod_rule", resource_id=str(rule_id))
        rule = (await session.execute(select(SoDRule).where(SoDRule.id == rule_id))).scalar_one_or_none()
        if rule is None:
            raise NotFoundException("SoD rule not found.")
        if rule.is_mandatory or rule.tenant_id is None:
            raise ForbiddenException("Mandatory Separation of Duties rules cannot be deleted.", error_code="PROTECTED_POLICY_IMMUTABLE")

        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id)
        await session.delete(rule)
        await session.flush()
        await self._commit_tenant_mutation(session, tenant_id=actor.tenant_id, stale_val=stale_val)
        return {"status": "deleted", "rule_id": str(rule_id)}

    # ------------------------------------------------------------------
    # Break-Glass Emergency Clinical Sessions & Audit Logs
    # ------------------------------------------------------------------

    @staticmethod
    def _to_bg_public(bg: BreakGlassSession) -> BreakGlassPublic:
        return BreakGlassPublic(
            id=bg.id,
            tenant_id=bg.tenant_id,
            branch_id=bg.branch_id,
            user_id=bg.user_id,
            reason_code=bg.reason_code,
            justification=bg.justification,
            target_resource_type=bg.target_resource_type,
            target_resource_id=bg.target_resource_id,
            status=bg.status,
            activated_at=bg.activated_at,
            expires_at=bg.expires_at,
            review_status=bg.review_status,
            reviewed_by=bg.reviewed_by,
            reviewed_at=bg.reviewed_at,
            review_notes=bg.review_notes,
        )

    async def activate_break_glass(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        payload: BreakGlassActivateRequest,
    ) -> BreakGlassPublic:
        if actor.tenant_id is None or actor.user_id is None:
            raise ValidationException("Tenant and user context required.")
        if payload.duration_minutes > self.settings.AUTHZ_MAX_BREAK_GLASS_MINUTES:
            raise ValidationException(f"Maximum break-glass duration is {self.settings.AUTHZ_MAX_BREAK_GLASS_MINUTES} minutes.")
        await self.authorize_pap_action(
            actor=actor,
            permission_code="authorization:break_glass:activate",
            resource_type="break_glass_session",
            branch_id=actor.branch_id,
        )

        now = datetime.now(UTC)
        expires_at = now + timedelta(minutes=payload.duration_minutes)
        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id, actor.user_id)
        bg = BreakGlassSession(
            tenant_id=actor.tenant_id,
            branch_id=actor.branch_id,
            user_id=actor.user_id,
            reason_code=payload.reason_code,
            justification=payload.justification,
            target_resource_type=payload.target_resource_type,
            target_resource_id=payload.target_resource_id,
            status=BreakGlassStatus.ACTIVE,
            activated_at=now,
            expires_at=expires_at,
            review_status=BreakGlassReviewStatus.PENDING_REVIEW,
        )
        session.add(bg)
        await session.flush()
        session.add(
            build_outbox_record(
                AuthzOutboxEvent,
                event_name="authorization.break_glass.activated.v1",
                tenant_id=actor.tenant_id,
                correlation_id=get_correlation_id() or None,
                payload={
                    "tenant_id": str(actor.tenant_id),
                    "branch_id": str(actor.branch_id) if actor.branch_id else None,
                    "user_id": str(actor.user_id),
                    "break_glass_id": str(bg.id),
                    "expires_at": expires_at.isoformat(),
                },
            )
        )
        await session.flush()
        result = self._to_bg_public(bg)
        await self._commit_tenant_mutation(
            session,
            tenant_id=actor.tenant_id,
            stale_val=stale_val,
            target_user_id=actor.user_id,
        )
        return result

    async def revoke_break_glass(self, session: AsyncSession, *, actor: ActorContext, bg_id: UUID) -> BreakGlassPublic:
        if actor.tenant_id is None:
            raise ValidationException("Tenant context is required.")
        await self.authorize_pap_action(
            actor=actor,
            permission_code="authorization:break_glass:review",
            resource_type="break_glass_session",
            resource_id=str(bg_id),
        )
        bg = (await session.execute(select(BreakGlassSession).where(BreakGlassSession.id == bg_id))).scalar_one_or_none()
        if bg is None:
            raise NotFoundException("Break-glass session not found.")
        stale_val, _ = await self._begin_tenant_mutation(actor.tenant_id, bg.user_id)
        bg.status = BreakGlassStatus.REVOKED
        bg.revoked_at = datetime.now(UTC)
        bg.revoked_by = actor.user_id
        await session.flush()
        result = self._to_bg_public(bg)
        await self._commit_tenant_mutation(session, tenant_id=actor.tenant_id, stale_val=stale_val, target_user_id=bg.user_id)
        return result

    async def review_break_glass(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        bg_id: UUID,
        payload: BreakGlassReviewRequest,
    ) -> BreakGlassPublic:
        if actor.tenant_id is None or actor.user_id is None:
            raise ValidationException("Tenant and user context required.")
        bg = (await session.execute(select(BreakGlassSession).where(BreakGlassSession.id == bg_id))).scalar_one_or_none()
        if bg is None:
            raise NotFoundException("Break-glass session not found.")
        if bg.user_id == actor.user_id:
            raise ForbiddenException(
                "Actors cannot review their own emergency break-glass sessions.",
                error_code="DYNAMIC_SOD_VIOLATION",
            )
        await self.authorize_pap_action(
            actor=actor,
            permission_code="authorization:break_glass:review",
            resource_type="break_glass_session",
            resource_id=str(bg_id),
            created_by=bg.user_id,
        )
        bg.review_status = payload.review_status
        bg.reviewed_by = actor.user_id
        bg.reviewed_at = datetime.now(UTC)
        bg.review_notes = payload.review_notes
        await session.flush()
        await session.commit()
        return self._to_bg_public(bg)

    async def list_decision_logs(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        limit: int = 50,
    ) -> list[DecisionLogPublic]:
        await self.authorize_pap_action(actor=actor, permission_code="authorization:decision_log:read", resource_type="decision_log")
        rows = (
            await session.execute(
                select(DecisionLog).order_by(DecisionLog.created_at.desc()).limit(min(limit, 200))
            )
        ).scalars().all()
        return [
            DecisionLogPublic(
                id=r.id,
                decision_id=r.decision_id,
                correlation_id=r.correlation_id,
                tenant_id=r.tenant_id,
                branch_id=r.branch_id,
                user_id=r.user_id,
                caller_service=r.caller_service,
                permission_code=r.permission_code,
                resource_type=r.resource_type,
                resource_id=r.resource_id,
                decision=r.decision.value,
                reason_code=r.reason_code,
                policy_version=r.policy_version,
                break_glass_id=r.break_glass_id,
                created_at=r.created_at,
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Platform Administration (Blocker B: internal DB session, tenant_id=None, MFA proof)
    # ------------------------------------------------------------------

    async def list_platform_assignments(self, session: AsyncSession, *, actor: ActorContext) -> list[AssignmentPublic]:
        await self.authorize_pap_action(actor=actor, permission_code="platform:rbac:manage", resource_type="platform")
        rows = (
            await session.execute(
                select(RoleAssignment, Role.code)
                .join(Role, Role.id == RoleAssignment.role_id)
                .where(RoleAssignment.tenant_id.is_(None), RoleAssignment.scope_type == ScopeType.PLATFORM)
            )
        ).all()
        return [await self._load_assignment_public(session, a, code) for a, code in rows]

    async def grant_platform_assignment(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        payload: RoleAssignmentCreateRequest,
    ) -> AssignmentPublic:
        await self.authorize_pap_action(actor=actor, permission_code="platform:rbac:manage", resource_type="platform")
        if payload.scope_type != ScopeType.PLATFORM:
            raise ValidationException("Platform endpoints accept only `scope_type='platform'`.")
        if payload.user_id == actor.user_id:
            raise ForbiddenException("Self-elevation of platform assignments is forbidden.", error_code="SELF_ELEVATION_FORBIDDEN")

        role = (
            await session.execute(select(Role).where(Role.id == payload.role_id, Role.deleted_at.is_(None)))
        ).scalar_one_or_none()
        if role is None or role.role_category != RoleCategory.PLATFORM:
            raise ValidationException("Target role must be an active platform role.")

        stale_val, _ = await self._begin_tenant_mutation(None, payload.user_id)
        assignment = RoleAssignment(
            tenant_id=None,
            user_id=payload.user_id,
            role_id=role.id,
            scope_type=ScopeType.PLATFORM,
            status=AssignmentStatus.ACTIVE,
            valid_from=payload.valid_from or datetime.now(UTC),
            valid_until=payload.valid_until,
            granted_by=actor.user_id,
            reason=payload.reason,
        )
        session.add(assignment)
        await session.flush()
        result = await self._load_assignment_public(session, assignment, role.code)
        await self._commit_tenant_mutation(session, tenant_id=None, stale_val=stale_val, target_user_id=payload.user_id)
        return result

    async def grant_platform_assignment_internal(
        self,
        session: AsyncSession,
        *,
        user_id: UUID,
        role_code: str,
        actor_user_id: UUID | None,
        reason: str,
    ) -> AssignmentPublic:
        """Idempotently grant an active platform role to an operator from trusted `platform` service."""
        role = (
            await session.execute(
                select(Role).where(
                    Role.tenant_id.is_(None),
                    Role.code == role_code.strip().lower(),
                    Role.role_category == RoleCategory.PLATFORM,
                    Role.status == RoleStatus.ACTIVE,
                    Role.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if role is None:
            raise ValidationException(f"Platform role '{role_code}' not found or inactive.")

        stale_val, _ = await self._begin_tenant_mutation(None, user_id)
        existing = (
            await session.execute(
                select(RoleAssignment)
                .where(
                    RoleAssignment.tenant_id.is_(None),
                    RoleAssignment.user_id == user_id,
                    RoleAssignment.role_id == role.id,
                    RoleAssignment.scope_type == ScopeType.PLATFORM,
                    RoleAssignment.status == AssignmentStatus.ACTIVE,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if existing is not None:
            res = await self._load_assignment_public(session, existing, role.code)
            await self._commit_tenant_mutation(session, tenant_id=None, stale_val=stale_val, target_user_id=user_id)
            return res

        assignment = RoleAssignment(
            tenant_id=None,
            user_id=user_id,
            role_id=role.id,
            scope_type=ScopeType.PLATFORM,
            status=AssignmentStatus.ACTIVE,
            valid_from=datetime.now(UTC),
            granted_by=actor_user_id,
            reason=reason,
        )
        session.add(assignment)
        await session.flush()
        session.add(
            build_outbox_record(
                AuthzOutboxEvent,
                event_name="authorization.assignment.granted.v1",
                tenant_id=None,
                correlation_id=get_correlation_id() or None,
                payload={
                    "assignment_id": str(assignment.id),
                    "tenant_id": None,
                    "user_id": str(user_id),
                    "role_code": role.code,
                    "scope_type": ScopeType.PLATFORM.value,
                },
            )
        )
        result = await self._load_assignment_public(session, assignment, role.code)
        await self._commit_tenant_mutation(session, tenant_id=None, stale_val=stale_val, target_user_id=user_id)
        return result

    async def revoke_platform_assignments_internal(
        self,
        session: AsyncSession,
        *,
        user_id: UUID,
        actor_user_id: UUID | None,
        reason: str,
    ) -> int:
        """Revoke all active platform assignments for a user, protecting the last active super admin."""
        if actor_user_id is not None and actor_user_id == user_id:
            raise ForbiddenException(
                "Self-revocation of platform assignments is forbidden.",
                error_code="SELF_ELEVATION_FORBIDDEN",
            )

        super_role_id = role_uuid("platform_super_admin")
        # Serialize concurrent super-admin revocations across requests to prevent two simultaneous
        # revocations of the last two active super admins from both passing the count check.
        await session.execute(text("SELECT pg_advisory_xact_lock(hashtext('uhms_authz_super_admin_guard'))"))
        user_assignments = list(
            (
                await session.execute(
                    select(RoleAssignment)
                    .where(
                        RoleAssignment.tenant_id.is_(None),
                        RoleAssignment.user_id == user_id,
                        RoleAssignment.scope_type == ScopeType.PLATFORM,
                        RoleAssignment.status == AssignmentStatus.ACTIVE,
                    )
                    .with_for_update()
                )
            )
            .scalars()
            .all()
        )
        if not user_assignments:
            return 0

        if any(a.role_id == super_role_id for a in user_assignments):
            other_active_supers = int(
                (
                    await session.execute(
                        select(func.count(func.distinct(RoleAssignment.user_id))).where(
                            RoleAssignment.tenant_id.is_(None),
                            RoleAssignment.role_id == super_role_id,
                            RoleAssignment.scope_type == ScopeType.PLATFORM,
                            RoleAssignment.status == AssignmentStatus.ACTIVE,
                            RoleAssignment.user_id != user_id,
                        )
                    )
                ).scalar_one()
                or 0
            )
            if other_active_supers < 1:
                raise ConflictException(
                    "Cannot revoke the last active platform_super_admin.",
                    error_code="LAST_SUPER_ADMIN_PROTECTED",
                )

        stale_val, _ = await self._begin_tenant_mutation(None, user_id)
        now = datetime.now(UTC)
        for item in user_assignments:
            item.status = AssignmentStatus.REVOKED
            item.revoked_at = now
            item.revoked_by = actor_user_id
            item.reason = reason
            session.add(
                build_outbox_record(
                    AuthzOutboxEvent,
                    event_name="authorization.assignment.revoked.v1",
                    tenant_id=None,
                    correlation_id=get_correlation_id() or None,
                    payload={
                        "assignment_id": str(item.id),
                        "tenant_id": None,
                        "user_id": str(user_id),
                        "reason": reason,
                    },
                )
            )
        await session.flush()
        await self._commit_tenant_mutation(session, tenant_id=None, stale_val=stale_val, target_user_id=user_id)
        return len(user_assignments)

    async def get_tenant_rollout(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        tenant_id: UUID,
    ) -> TenantRolloutPublic:
        await self.authorize_pap_action(actor=actor, permission_code="platform:rbac:manage", resource_type="platform")
        row = (
            await session.execute(select(TenantRolloutState).where(TenantRolloutState.tenant_id == tenant_id))
        ).scalar_one_or_none()
        if row is None:
            raise NotFoundException("Tenant rollout record not found.")
        return TenantRolloutPublic(
            tenant_id=row.tenant_id,
            bootstrap_status=row.bootstrap_status,
            enforcement_mode=row.enforcement_mode,
            rollout_version=row.rollout_version,
            notes=row.notes,
            updated_at=row.updated_at,
        )

    async def _sync_rollout_to_tenant_service(
        self,
        *,
        tenant_id: UUID,
        enforcement_mode: RolloutEnforcementMode,
        rollout_version: int,
        notes: str | None,
    ) -> None:
        """Synchronously push persisted versioned rollout mode to Tenant so `hospital` never lags."""
        import httpx

        if not self.settings.SERVICE_PRIVATE_KEY_PEM:
            raise ServiceUnavailableException(
                "Service signing key unavailable for tenant rollout synchronization.",
                error_code="TENANT_SERVICE_UNAVAILABLE",
            )
        svc_token = mint_service_token(
            caller_service="authorization",
            target_service="tenant",
            private_key=load_ed25519_private_key(self.settings.SERVICE_PRIVATE_KEY_PEM),
            kid=self.settings.SERVICE_KEY_ID,
            issuer=self.settings.SERVICE_TOKEN_ISSUER,
            ttl_seconds=30,
        )
        url = f"{self.settings.TENANT_SERVICE_URL.rstrip('/')}/internal/v1/tenant/hospitals/{tenant_id}/rollout"
        headers = {
            SERVICE_TOKEN_HEADER: f"Bearer {svc_token}",
            "X-Correlation-ID": get_correlation_id() or str(uuid.uuid4()),
        }
        body = {
            "enforcement_mode": enforcement_mode.value,
            "rollout_version": rollout_version,
            "notes": notes,
        }
        try:
            if self.http_client is not None:
                resp = await self.http_client.put(url, json=body, headers=headers)
            else:
                async with httpx.AsyncClient(timeout=3.0) as client:
                    resp = await client.put(url, json=body, headers=headers)
        except httpx.HTTPError as exc:
            raise ServiceUnavailableException(
                "Tenant service unreachable while updating rollout mode; failing closed.",
                error_code="TENANT_SERVICE_UNAVAILABLE",
            ) from exc

        if resp.status_code >= 500:
            raise ServiceUnavailableException(
                "Tenant service rejected rollout synchronization.",
                error_code="TENANT_SERVICE_UNAVAILABLE",
            )
        if resp.status_code != 200:
            raise ValidationException(f"Tenant rollout synchronization failed with HTTP {resp.status_code}.")

    async def update_tenant_rollout(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        tenant_id: UUID,
        payload: TenantRolloutUpdateRequest,
    ) -> TenantRolloutPublic:
        await self.authorize_pap_action(actor=actor, permission_code="platform:rbac:manage", resource_type="platform")
        row = (
            await session.execute(
                select(TenantRolloutState).where(TenantRolloutState.tenant_id == tenant_id).with_for_update()
            )
        ).scalar_one_or_none()
        if row is None:
            raise NotFoundException("Tenant rollout record not found.")
        if payload.enforcement_mode == RolloutEnforcementMode.PDP_STRICT and row.bootstrap_status != BootstrapStatus.COMPLETED:
            raise ConflictException(
                "Cannot enable 'pdp_strict' before hospital_owner bootstrap status is 'completed'.",
                error_code="BOOTSTRAP_NOT_COMPLETED",
            )
        if (
            row.enforcement_mode == RolloutEnforcementMode.PDP_STRICT
            and payload.enforcement_mode != RolloutEnforcementMode.PDP_STRICT
            and (not payload.notes or len(payload.notes.strip()) < 5)
        ):
            raise ValidationException(
                "Downgrading from 'pdp_strict' requires a written justification in 'notes'.",
                error_code="ROLLOUT_JUSTIFICATION_REQUIRED",
            )

        now = datetime.now(UTC)
        row.enforcement_mode = payload.enforcement_mode
        row.rollout_version += 1
        row.notes = payload.notes
        row.updated_at = now
        session.add(
            build_outbox_record(
                AuthzOutboxEvent,
                event_name="authorization.rollout.updated.v1",
                tenant_id=None,
                correlation_id=get_correlation_id() or None,
                payload={
                    "tenant_id": str(tenant_id),
                    "enforcement_mode": row.enforcement_mode.value,
                    "rollout_version": row.rollout_version,
                    "bootstrap_status": row.bootstrap_status.value,
                    "notes": row.notes,
                },
            )
        )
        await session.flush()
        # Synchronously persist `hospital.authz_enforcement_mode` + version BEFORE committing; fails closed on outage.
        await self._sync_rollout_to_tenant_service(
            tenant_id=tenant_id,
            enforcement_mode=row.enforcement_mode,
            rollout_version=row.rollout_version,
            notes=row.notes,
        )
        await session.commit()
        return TenantRolloutPublic(
            tenant_id=row.tenant_id,
            bootstrap_status=row.bootstrap_status,
            enforcement_mode=row.enforcement_mode,
            rollout_version=row.rollout_version,
            notes=row.notes,
            updated_at=row.updated_at,
        )

    # ------------------------------------------------------------------
    # Bootstrap-Owner Idempotent Provisioning & Domain Event Consumers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_event_timestamp(event: EventEnvelope | dict[str, Any]) -> datetime | None:
        raw: Any = None
        if isinstance(event, EventEnvelope):
            raw = getattr(event, "timestamp", None) or getattr(event, "occurred_at", None)
            if raw is None and event.payload:
                raw = event.payload.get("occurred_at") or event.payload.get("updated_at")
        else:
            payload = event.get("payload") or {}
            raw = event.get("timestamp") or event.get("occurred_at") or payload.get("occurred_at") or payload.get("updated_at")
        if raw is None:
            return None
        if isinstance(raw, datetime):
            return raw if raw.tzinfo is not None else raw.replace(tzinfo=UTC)
        if isinstance(raw, str):
            try:
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
            except ValueError:
                return None
        return None

    async def _pre_stamp_stale_keys(self, *, keys: list[str]) -> dict[str, str]:
        """Best-effort pre-commit `stale` marker; never hides post-commit invalidation requirement."""
        if not keys or not self.redis_manager.enabled:
            return {}
        client = self.redis_manager.get_client()
        if client is None:
            return {}
        markers = {k: f"stale:{uuid.uuid4()}" for k in dict.fromkeys(keys)}
        try:
            pipe = client.pipeline(transaction=True)
            for k, val in markers.items():
                pipe.set(k, val, ex=3600)
            await pipe.execute()
            return markers
        except (RedisError, OSError, TimeoutError):
            return {}

    async def _advance_redis_versions(
        self,
        *,
        tenant_versions: dict[UUID, tuple[int, str]] | None = None,
        subject_versions: dict[tuple[UUID, UUID], tuple[int, str]] | None = None,
    ) -> None:
        """Strictly advance Redis version fences post-commit; raises ServiceUnavailableException on outage."""
        redis = self._require_redis()
        try:
            for tid, (new_tv, stale_val) in (tenant_versions or {}).items():
                await redis.eval(
                    _LUA_COMMIT_VERSION,
                    1,
                    _tver_key(tid),
                    f"v:{new_tv}",
                    stale_val,
                    str(new_tv),
                    "3600",
                )
            for (tid, uid), (new_uv, stale_val) in (subject_versions or {}).items():
                await redis.eval(
                    _LUA_COMMIT_VERSION,
                    1,
                    _uver_key(tid, uid),
                    f"v:{new_uv}",
                    stale_val,
                    str(new_uv),
                    "3600",
                )
        except (RedisError, OSError, TimeoutError) as exc:
            raise ServiceUnavailableException(
                "Authorization Redis invalidation failed; state left fail-closed pending retry.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            ) from exc

    async def flush_pending_invalidations(self) -> int:
        """Sweep PG rows marked `invalidation_pending=True` and heal Redis version keys safely."""
        if not self.redis_manager.enabled:
            return 0
        redis = self.redis_manager.get_client()
        if redis is None:
            return 0

        cleared = 0
        async with self.internal_db_manager.session(internal_service=True) as session:
            pending_pvs = (
                await session.execute(
                    select(PolicyVersion)
                    .where(PolicyVersion.invalidation_pending.is_(True))
                    .with_for_update(skip_locked=True)
                )
            ).scalars().all()
            pending_svs = (
                await session.execute(
                    select(SubjectVersion)
                    .where(SubjectVersion.invalidation_pending.is_(True))
                    .with_for_update(skip_locked=True)
                )
            ).scalars().all()

            for pv in pending_pvs:
                try:
                    res = await redis.eval(
                        _LUA_FLUSH_VERSION,
                        1,
                        _tver_key(pv.tenant_id),
                        f"v:{pv.version}",
                        str(pv.version),
                        "3600",
                    )
                    if res == 1:
                        pv.invalidation_pending = False
                        cleared += 1
                except (RedisError, OSError, TimeoutError):
                    await session.commit()
                    return cleared

            for sv in pending_svs:
                try:
                    res = await redis.eval(
                        _LUA_FLUSH_VERSION,
                        1,
                        _uver_key(sv.tenant_id, sv.user_id),
                        f"v:{sv.version}",
                        str(sv.version),
                        "3600",
                    )
                    if res == 1:
                        sv.invalidation_pending = False
                        cleared += 1
                except (RedisError, OSError, TimeoutError):
                    await session.commit()
                    return cleared

            await session.commit()
        return cleared

    async def bootstrap_owner_internal(
        self,
        session: AsyncSession,
        *,
        payload: BootstrapOwnerProvisionRequest,
    ) -> BootstrapOwnerProvisionResponse:
        """Idempotently grant `hospital_owner` (`scope='tenant'`) inside internal session."""
        ho_role_id = role_uuid("hospital_owner")
        pv = await self._ensure_policy_version_row(session, payload.tenant_id, lock=True)
        sv = await self._ensure_subject_version_row(session, payload.tenant_id, payload.user_id, lock=True)

        existing = (
            await session.execute(
                select(RoleAssignment).where(
                    RoleAssignment.tenant_id == payload.tenant_id,
                    RoleAssignment.user_id == payload.user_id,
                    RoleAssignment.role_id == ho_role_id,
                    RoleAssignment.status == AssignmentStatus.ACTIVE,
                )
            )
        ).scalar_one_or_none()

        stale_val, _ = await self._begin_tenant_mutation(payload.tenant_id, payload.user_id)

        if existing is None:
            assignment = RoleAssignment(
                tenant_id=payload.tenant_id,
                user_id=payload.user_id,
                role_id=ho_role_id,
                scope_type=ScopeType.TENANT,
                status=AssignmentStatus.ACTIVE,
                valid_from=datetime.now(UTC),
                reason=payload.reason,
            )
            session.add(assignment)
            await session.flush()
            assignment_id = assignment.id
        else:
            assignment_id = existing.id

        now = datetime.now(UTC)
        rollout_stmt = (
            pg_insert(TenantRolloutState)
            .values(
                tenant_id=payload.tenant_id,
                bootstrap_status=BootstrapStatus.COMPLETED,
                enforcement_mode=RolloutEnforcementMode.BOOTSTRAP_ONLY,
                updated_at=now,
            )
            .on_conflict_do_update(
                index_elements=["tenant_id"],
                set_={
                    "bootstrap_status": BootstrapStatus.COMPLETED,
                    "updated_at": now,
                },
            )
        )
        await session.execute(rollout_stmt)

        pv.version += 1
        pv.updated_at = now
        pv.invalidation_pending = True
        sv.version += 1
        sv.is_revoked = False
        sv.updated_at = now
        sv.invalidation_pending = True

        session.add(
            build_outbox_record(
                AuthzOutboxEvent,
                event_name="authorization.bootstrap_owner.provisioned.v1",
                tenant_id=payload.tenant_id,
                correlation_id=get_correlation_id() or None,
                payload={
                    "tenant_id": str(payload.tenant_id),
                    "user_id": str(payload.user_id),
                    "assignment_id": str(assignment_id),
                },
            )
        )
        await session.flush()
        new_tv = pv.version
        new_uv = sv.version
        # Re-stamp stale immediately before commit so concurrent readers never write back stale cache
        markers = await self._pre_stamp_stale_keys(
            keys=[_tver_key(payload.tenant_id), _uver_key(payload.tenant_id, payload.user_id)]
        )
        t_stale = markers.get(_tver_key(payload.tenant_id), stale_val)
        u_stale = markers.get(_uver_key(payload.tenant_id, payload.user_id), stale_val)
        await session.commit()

        await self._advance_redis_versions(
            tenant_versions={payload.tenant_id: (new_tv, t_stale)},
            subject_versions={(payload.tenant_id, payload.user_id): (new_uv, u_stale)},
        )
        async with self.internal_db_manager.session(
            tenant_id=payload.tenant_id, user_id=payload.user_id, internal_service=True
        ) as clr_sess:
            pv_c = await self._ensure_policy_version_row(clr_sess, payload.tenant_id, lock=True)
            if pv_c.version == new_tv:
                pv_c.invalidation_pending = False
            sv_c = await self._ensure_subject_version_row(clr_sess, payload.tenant_id, payload.user_id, lock=True)
            if sv_c.version == new_uv:
                sv_c.invalidation_pending = False
            await clr_sess.commit()

        return BootstrapOwnerProvisionResponse(
            assignment_id=assignment_id,
            tenant_id=payload.tenant_id,
            user_id=payload.user_id,
            role_code="hospital_owner",
            bootstrap_status=BootstrapStatus.COMPLETED,
        )

    async def handle_domain_event(self, event: EventEnvelope | dict[str, Any]) -> bool:
        """Consume Auth and Tenant lifecycle/membership events idempotently with advisory serialization & C2 Redis fencing."""
        if isinstance(event, EventEnvelope):
            raw_event_id = event.event_id
            event_type = event.event_name
            payload = event.payload or {}
        else:
            raw_event_id = event.get("event_id")
            event_type = event.get("event_name") or event.get("event_type") or ""
            payload = event.get("payload") or {}
        if not raw_event_id or not event_type:
            return True

        event_uuid = raw_event_id if isinstance(raw_event_id, UUID) else UUID(str(raw_event_id))
        event_ts = self._extract_event_timestamp(event)
        lock_key = int.from_bytes(hashlib.blake2b(event_uuid.bytes, digest_size=8).digest(), "big", signed=True)

        # Serialize concurrent competing deliveries of the same `event_id` using ONE pinned connection
        # across Phases 1-3 (no nested-session pool deadlock, same physical connection for lock/unlock,
        # and guaranteed connection invalidation on unlock failure).
        if getattr(self.internal_db_manager, "_engine", None) is None:
            self.internal_db_manager.connect()
        async with self.internal_db_manager.engine.connect() as conn:
            lock_acquired = False
            main_exc: BaseException | None = None
            try:
                await conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": lock_key})
                lock_acquired = True
                await conn.commit()
                async with AsyncSession(bind=conn, expire_on_commit=False) as session:
                    return await self._handle_domain_event_locked(
                        session,
                        event_uuid=event_uuid,
                        event_type=event_type,
                        payload=payload,
                        event_ts=event_ts,
                    )
            except BaseException as exc:
                main_exc = exc
                raise
            finally:
                unlocked = False
                try:
                    if conn.in_transaction():
                        await conn.rollback()
                    if lock_acquired:
                        unlocked = bool(await conn.scalar(text("SELECT pg_advisory_unlock(:k)"), {"k": lock_key}))
                        if conn.in_transaction():
                            await conn.commit()
                    if not lock_acquired or not unlocked or main_exc is not None:
                        await conn.invalidate()
                except BaseException as unlock_exc:
                    try:
                        await conn.invalidate()
                    except Exception:
                        pass
                    if main_exc is None:
                        raise unlock_exc
                else:
                    if lock_acquired and not unlocked and main_exc is None:
                        raise RuntimeError(f"Advisory lock {lock_key} was not held/released cleanly.")

    @staticmethod
    async def _set_internal_tx_context(session: AsyncSession) -> None:
        await session.execute(text("SELECT set_config('app.current_tenant_id', '', true)"))
        await session.execute(text("SELECT set_config('app.current_user_id', '', true)"))
        await session.execute(text("SELECT set_config('app.internal_service', 'true', true)"))

    @staticmethod
    async def _record_processed_event(session: AsyncSession, *, event_uuid: UUID, event_type: str) -> None:
        await session.execute(
            pg_insert(AuthzProcessedEvent)
            .values(event_id=event_uuid, event_name=event_type)
            .on_conflict_do_nothing(index_elements=["event_id"])
        )

    async def _handle_domain_event_locked(
        self,
        session: AsyncSession,
        *,
        event_uuid: UUID,
        event_type: str,
        payload: dict[str, Any],
        event_ts: datetime | None,
    ) -> bool:
        now = datetime.now(UTC)

        # Phase 1: set tx-local internal RLS GUC, check processed ledger & commit durable PG state
        await self._set_internal_tx_context(session)
        committed_tids: dict[UUID, int] = {}
        committed_sids: dict[tuple[UUID, UUID], int] = {}
        stale_keys_needed: list[str] = []
        stale_markers: dict[str, str] = {}
        is_stale_noop = False

        already = (
            await session.execute(
                select(AuthzProcessedEvent).where(AuthzProcessedEvent.event_id == event_uuid)
            )
        ).scalar_one_or_none()
        if already is not None:
            return True

        if event_type == "tenant.hospital.registered.v1":
            tid = UUID(str(payload.get("tenant_id") or payload["hospital_id"]))
            await self._record_processed_event(session, event_uuid=event_uuid, event_type=event_type)
            await self._ensure_policy_version_row(session, tid, lock=True)
            await session.execute(
                pg_insert(TenantRolloutState)
                .values(
                    tenant_id=tid,
                    bootstrap_status=BootstrapStatus.PENDING,
                    enforcement_mode=RolloutEnforcementMode.BOOTSTRAP_ONLY,
                    updated_at=now,
                )
                .on_conflict_do_nothing(index_elements=["tenant_id"])
            )
            await session.commit()
            return True

        if event_type == "tenant.membership.granted.v1" and payload.get("is_bootstrap_owner") is True:
            tid = UUID(str(payload["tenant_id"]))
            uid = UUID(str(payload["user_id"]))
            ho_role_id = role_uuid("hospital_owner")
            pv = await self._ensure_policy_version_row(session, tid, lock=True)
            sv = await self._ensure_subject_version_row(session, tid, uid, lock=True)
            if sv.last_event_id != event_uuid or pv.last_event_id != event_uuid:
                existing = (
                    await session.execute(
                        select(RoleAssignment).where(
                            RoleAssignment.tenant_id == tid,
                            RoleAssignment.user_id == uid,
                            RoleAssignment.role_id == ho_role_id,
                            RoleAssignment.status == AssignmentStatus.ACTIVE,
                        )
                    )
                ).scalar_one_or_none()
                if existing is None:
                    session.add(
                        RoleAssignment(
                            tenant_id=tid,
                            user_id=uid,
                            role_id=ho_role_id,
                            scope_type=ScopeType.TENANT,
                            status=AssignmentStatus.ACTIVE,
                            valid_from=now,
                            reason="Tenant onboarding bootstrap owner event",
                        )
                    )
                await session.execute(
                    pg_insert(TenantRolloutState)
                    .values(
                        tenant_id=tid,
                        bootstrap_status=BootstrapStatus.COMPLETED,
                        enforcement_mode=RolloutEnforcementMode.BOOTSTRAP_ONLY,
                        updated_at=now,
                    )
                    .on_conflict_do_update(
                        index_elements=["tenant_id"],
                        set_={"bootstrap_status": BootstrapStatus.COMPLETED, "updated_at": now},
                    )
                )
                if pv.last_event_id != event_uuid:
                    pv.version += 1
                    pv.invalidation_pending = True
                    pv.last_event_id = event_uuid
                    pv.updated_at = now
                if sv.last_event_id != event_uuid:
                    sv.version += 1
                    sv.is_revoked = False
                    sv.invalidation_pending = True
                    sv.last_event_id = event_uuid
                    sv.updated_at = now
                stale_keys_needed.extend([_tver_key(tid), _uver_key(tid, uid)])
                stale_markers = await self._pre_stamp_stale_keys(keys=stale_keys_needed)
                await session.commit()
            committed_tids[tid] = pv.version
            committed_sids[(tid, uid)] = sv.version

        elif event_type in ("tenant.membership.revoked.v1", "tenant.membership.updated.v1"):
            tid = UUID(str(payload["tenant_id"]))
            uid = UUID(str(payload["user_id"]))
            is_revoked = event_type == "tenant.membership.revoked.v1" or str(payload.get("status", "")).lower() in (
                "suspended",
                "revoked",
            )
            raw_mver = payload.get("membership_version")
            incoming_ver = int(raw_mver) if raw_mver is not None else None

            pv = await self._ensure_policy_version_row(session, tid, lock=True)
            sv = await self._ensure_subject_version_row(session, tid, uid, lock=True)

            if sv.last_event_id == event_uuid and pv.last_event_id == event_uuid:
                if pv.invalidation_pending:
                    stale_keys_needed.append(_tver_key(tid))
                if sv.invalidation_pending:
                    stale_keys_needed.append(_uver_key(tid, uid))
                stale_markers = await self._pre_stamp_stale_keys(keys=stale_keys_needed)
                committed_tids[tid] = pv.version
                committed_sids[(tid, uid)] = sv.version
            else:
                if incoming_ver is not None and incoming_ver < sv.source_version:
                    is_stale_noop = True
                elif (
                    incoming_ver is not None
                    and incoming_ver == sv.source_version
                    and event_ts is not None
                    and sv.last_event_timestamp is not None
                    and event_ts < sv.last_event_timestamp
                ):
                    is_stale_noop = True
                elif (
                    incoming_ver is None
                    and event_ts is not None
                    and sv.last_event_timestamp is not None
                    and event_ts < sv.last_event_timestamp
                ):
                    is_stale_noop = True

                if is_stale_noop:
                    await self._record_processed_event(session, event_uuid=event_uuid, event_type=event_type)
                    await session.commit()
                    return True

                if incoming_ver is not None and incoming_ver > sv.source_version:
                    sv.source_version = incoming_ver
                if event_ts is not None and (sv.last_event_timestamp is None or event_ts >= sv.last_event_timestamp):
                    sv.last_event_timestamp = event_ts

                if is_revoked:
                    sv.is_revoked = True
                    await session.execute(
                        update(RoleAssignment)
                        .where(
                            RoleAssignment.tenant_id == tid,
                            RoleAssignment.user_id == uid,
                            RoleAssignment.status == AssignmentStatus.ACTIVE,
                        )
                        .values(
                            status=AssignmentStatus.REVOKED,
                            reason="Membership revoked or suspended in tenant service",
                        )
                    )
                    await session.execute(
                        update(BreakGlassSession)
                        .where(
                            BreakGlassSession.tenant_id == tid,
                            BreakGlassSession.user_id == uid,
                            BreakGlassSession.status == BreakGlassStatus.ACTIVE,
                        )
                        .values(status=BreakGlassStatus.REVOKED)
                    )
                elif str(payload.get("status", "")).lower() == "active":
                    sv.is_revoked = False

                if sv.last_event_id != event_uuid:
                    sv.version += 1
                    sv.invalidation_pending = True
                    sv.last_event_id = event_uuid
                    sv.updated_at = now
                if pv.last_event_id != event_uuid:
                    pv.version += 1
                    pv.invalidation_pending = True
                    pv.last_event_id = event_uuid
                    pv.updated_at = now
                stale_markers = await self._pre_stamp_stale_keys(keys=[_tver_key(tid), _uver_key(tid, uid)])
                await session.commit()
                committed_tids[tid] = pv.version
                committed_sids[(tid, uid)] = sv.version

        elif event_type == "auth.user.status_changed.v1":
            uid = UUID(str(payload["user_id"]))
            new_status = str(payload.get("status") or payload.get("new_status") or "").lower()
            raw_uver = payload.get("version") or payload.get("user_version")
            incoming_ver = int(raw_uver) if raw_uver is not None else None
            sv_tids = set(
                (await session.execute(select(SubjectVersion.tenant_id).where(SubjectVersion.user_id == uid)))
                .scalars()
                .all()
            )
            ra_tids = {
                (t if t is not None else PLATFORM_SENTINEL_TENANT_ID)
                for t in (
                    await session.execute(select(RoleAssignment.tenant_id).where(RoleAssignment.user_id == uid))
                )
                .scalars()
                .all()
            }
            target_tids = sv_tids | ra_tids | {PLATFORM_SENTINEL_TENANT_ID}
            stale_keys_to_stamp: list[str] = []
            any_pg_write = False
            for eff_tid in sorted(target_tids, key=str):
                sv = await self._ensure_subject_version_row(session, eff_tid, uid, lock=True)
                if sv.last_event_id == event_uuid:
                    committed_sids[(eff_tid, uid)] = sv.version
                    if sv.invalidation_pending:
                        stale_keys_to_stamp.append(_uver_key(eff_tid, uid))
                    continue
                if incoming_ver is not None and incoming_ver < sv.source_version:
                    continue
                if (
                    incoming_ver is not None
                    and incoming_ver == sv.source_version
                    and event_ts is not None
                    and sv.last_event_timestamp is not None
                    and event_ts < sv.last_event_timestamp
                ):
                    continue
                if (
                    incoming_ver is None
                    and event_ts is not None
                    and sv.last_event_timestamp is not None
                    and event_ts < sv.last_event_timestamp
                ):
                    continue
                if new_status == "active":
                    sv.is_globally_deactivated = False
                else:
                    sv.is_globally_deactivated = True
                if incoming_ver is not None and incoming_ver > sv.source_version:
                    sv.source_version = incoming_ver
                if event_ts is not None and (sv.last_event_timestamp is None or event_ts >= sv.last_event_timestamp):
                    sv.last_event_timestamp = event_ts
                sv.version += 1
                sv.invalidation_pending = True
                sv.last_event_id = event_uuid
                sv.updated_at = now
                any_pg_write = True
                committed_sids[(eff_tid, uid)] = sv.version
                stale_keys_to_stamp.append(_uver_key(eff_tid, uid))

            if not committed_sids:
                await self._record_processed_event(session, event_uuid=event_uuid, event_type=event_type)
                await session.commit()
                return True

            stale_markers = await self._pre_stamp_stale_keys(keys=stale_keys_to_stamp)
            if any_pg_write:
                await session.commit()

        elif event_type in ("tenant.hospital.lifecycle_changed.v1", "tenant.branch.updated.v1"):
            raw_tid = payload.get("tenant_id") or payload.get("hospital_id")
            if not raw_tid:
                await self._record_processed_event(session, event_uuid=event_uuid, event_type=event_type)
                await session.commit()
                return True
            tid = UUID(str(raw_tid))
            pv = await self._ensure_policy_version_row(session, tid, lock=True)
            if pv.last_event_id == event_uuid:
                if pv.invalidation_pending:
                    stale_markers = await self._pre_stamp_stale_keys(keys=[_tver_key(tid)])
                committed_tids[tid] = pv.version
            else:
                if event_ts is not None and pv.last_event_timestamp is not None and event_ts < pv.last_event_timestamp:
                    await self._record_processed_event(session, event_uuid=event_uuid, event_type=event_type)
                    await session.commit()
                    return True
                if event_ts is not None and (pv.last_event_timestamp is None or event_ts >= pv.last_event_timestamp):
                    pv.last_event_timestamp = event_ts
                pv.version += 1
                pv.invalidation_pending = True
                pv.last_event_id = event_uuid
                pv.updated_at = now
                stale_markers = await self._pre_stamp_stale_keys(keys=[_tver_key(tid)])
                await session.commit()
                committed_tids[tid] = pv.version

        else:
            await self._record_processed_event(session, event_uuid=event_uuid, event_type=event_type)
            await session.commit()
            return True

        await session.commit()

        # Phase 2 (Post-Commit): Redis invalidation MUST succeed BEFORE acking / recording `processed_events`!
        await self._advance_redis_versions(
            tenant_versions={tid: (ver, stale_markers.get(_tver_key(tid), "")) for tid, ver in committed_tids.items()},
            subject_versions={
                (tid, uid): (ver, stale_markers.get(_uver_key(tid, uid), ""))
                for (tid, uid), ver in committed_sids.items()
            },
        )

        # Phase 3: Redis advancement succeeded -> start fresh tx with internal RLS GUC, clear `invalidation_pending` & record `processed_events`!
        await self._set_internal_tx_context(session)
        for tid, committed_tv in committed_tids.items():
            pv_a = await self._ensure_policy_version_row(session, tid, lock=True)
            if pv_a.version == committed_tv:
                pv_a.invalidation_pending = False
        for (tid, uid), committed_uv in committed_sids.items():
            sv_a = await self._ensure_subject_version_row(session, tid, uid, lock=True)
            if sv_a.version == committed_uv:
                sv_a.invalidation_pending = False
        await session.execute(
            pg_insert(AuthzProcessedEvent)
            .values(event_id=event_uuid, event_name=event_type)
            .on_conflict_do_nothing(index_elements=["event_id"])
        )
        await session.commit()
        return True


class AuthorizationDlqReplayTracker:
    """Durable PostgreSQL-backed per-message DLQ replay cap ledger across crash windows and replicas."""

    def __init__(self, internal_db_manager: DatabaseManager) -> None:
        self._internal_db_manager = internal_db_manager

    async def claim_replay_slot(
        self,
        *,
        queue_name: str,
        message_key: str,
        header_replay_count: int,
        replay_limit: int,
    ) -> DlqReplayClaim:
        """Atomically claim one replay budget slot before publish, preventing crash-window bypass."""
        now = datetime.now(UTC)
        if getattr(self._internal_db_manager, "_engine", None) is None:
            self._internal_db_manager.connect()
        async with self._internal_db_manager.session(internal_service=True) as session:
            await session.execute(
                pg_insert(DlqReplayState)
                .values(
                    queue_name=queue_name,
                    message_key=message_key,
                    replay_count=0,
                    updated_at=now,
                )
                .on_conflict_do_nothing(index_elements=["queue_name", "message_key"])
            )
            row = (
                await session.execute(
                    select(DlqReplayState)
                    .where(
                        DlqReplayState.queue_name == queue_name,
                        DlqReplayState.message_key == message_key,
                    )
                    .with_for_update()
                )
            ).scalar_one()
            effective_current = max(int(row.replay_count), int(header_replay_count))
            if row.quarantined_at is not None or effective_current >= replay_limit:
                row.replay_count = effective_current
                if row.quarantined_at is None:
                    row.quarantined_at = now
                    row.quarantine_reason = "max_replays_exceeded"
                row.updated_at = now
                await session.commit()
                return DlqReplayClaim(
                    allowed=False,
                    next_replay_count=effective_current,
                    reason=row.quarantine_reason or "max_replays_exceeded",
                )

            next_count = effective_current + 1
            row.replay_count = next_count
            row.last_replayed_at = now
            row.updated_at = now
            await session.commit()
            return DlqReplayClaim(allowed=True, next_replay_count=next_count, reason=None)

    async def mark_quarantined(
        self,
        *,
        queue_name: str,
        message_key: str,
        reason: str,
        min_replay_count: int,
    ) -> None:
        """Persist terminal quarantine state so subsequent crash redeliveries cannot replay."""
        now = datetime.now(UTC)
        if getattr(self._internal_db_manager, "_engine", None) is None:
            self._internal_db_manager.connect()
        async with self._internal_db_manager.session(internal_service=True) as session:
            stmt = pg_insert(DlqReplayState).values(
                queue_name=queue_name,
                message_key=message_key,
                replay_count=max(0, int(min_replay_count)),
                quarantined_at=now,
                quarantine_reason=reason[:128],
                updated_at=now,
            )
            stmt = stmt.on_conflict_do_update(
                index_elements=["queue_name", "message_key"],
                set_={
                    "replay_count": func.greatest(DlqReplayState.replay_count, max(0, int(min_replay_count))),
                    "quarantined_at": func.coalesce(DlqReplayState.quarantined_at, now),
                    "quarantine_reason": func.coalesce(DlqReplayState.quarantine_reason, reason[:128]),
                    "updated_at": now,
                },
            )
            await session.execute(stmt)
            await session.commit()
