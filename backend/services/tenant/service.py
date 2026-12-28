"""Domain service logic for UHMS Tenant Management (`tenant`)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from uuid import UUID, uuid5

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from common.authorization import AuthorizationClient, ResourceContext
from common.exceptions import (
    ConflictException,
    ForbiddenException,
    NotFoundException,
    ServiceUnavailableException,
    ValidationException,
)
from common.logging import get_logger
from common.outbox import build_outbox_record
from common.redis import RedisManager
from common.security import (
    JWKSKeyStore,
    SERVICE_TOKEN_HEADER,
    ed25519_public_key_to_jwk,
    load_ed25519_private_key,
    load_ed25519_public_key,
    mint_service_token,
    mint_tenant_context_token,
    populate_context_gates,
    read_context_gates,
    revoke_tenant_context_jti,
    set_branch_gate,
    set_issued_context_token,
    set_membership_gate_min_ver,
    set_membership_gate_revoked,
    set_tenant_gate,
    validate_tenant_context_token,
)
from services.tenant.config import TenantSettings
from services.tenant.models import (
    Branch,
    BranchMembership,
    BranchStatus,
    BranchType,
    Building,
    Department,
    Floor,
    Hospital,
    MembershipStatus,
    NumberingConfig,
    OnboardingIdempotency,
    RevokedContextToken,
    Room,
    TenantMembership,
    TenantOutboxEvent,
    TenantProcessedEvent,
    TenantStatus,
    Ward,
)
from services.tenant.schemas import (
    BranchCreateRequest,
    BranchMembershipPublic,
    BranchPublic,
    BranchUpdateRequest,
    BuildingCreateRequest,
    BuildingPublic,
    ContextSelectRequest,
    DepartmentCreateRequest,
    DepartmentPublic,
    DepartmentUpdateRequest,
    FloorCreateRequest,
    FloorPublic,
    HospitalPublic,
    HospitalSettingsUpdateRequest,
    InternalContextVerifyResponse,
    InternalHospitalLimitsUpdateRequest,
    InternalHospitalUsageResponse,
    InternalLifecycleRequest,
    InternalOnboardHospitalRequest,
    InternalOnboardHospitalResponse,
    InternalScopeVerifyRequest,
    InternalScopeVerifyResponse,
    MembershipCreateRequest,
    MembershipPublic,
    MembershipUpdateRequest,
    MyTenantItem,
    NumberingConfigInput,
    NumberingConfigPublic,
    RoomCreateRequest,
    RoomPublic,
    TenantContextTokenResponse,
    WardCreateRequest,
    WardPublic,
)
from shared.context import ActorContext
from shared.events import EventEnvelope

logger = get_logger("uhms.tenant")

_ALLOWED_LIFECYCLE_TRANSITIONS: dict[TenantStatus, set[TenantStatus]] = {
    TenantStatus.PROVISIONING: {TenantStatus.ACTIVE, TenantStatus.SUSPENDED, TenantStatus.ARCHIVED},
    TenantStatus.ACTIVE: {TenantStatus.SUSPENDED, TenantStatus.ARCHIVED},
    TenantStatus.SUSPENDED: {TenantStatus.ACTIVE, TenantStatus.ARCHIVED},
    TenantStatus.ARCHIVED: set(),
}


class TenantService:
    """Encapsulates tenant onboarding, isolation, facility hierarchy, memberships, and context tokens."""

    def __init__(
        self,
        settings: TenantSettings,
        *,
        authorization_client: AuthorizationClient | None = None,
    ) -> None:
        self._settings = settings
        self._authorization_client = authorization_client
        assert settings.TENANT_JWT_PRIVATE_KEY_PEM is not None
        self._private_key: Ed25519PrivateKey = load_ed25519_private_key(
            settings.TENANT_JWT_PRIVATE_KEY_PEM
        )
        self._public_keys: dict[str, Ed25519PublicKey] = {
            settings.TENANT_JWT_KEY_ID: self._private_key.public_key()
        }
        for extra_kid, extra_pem in settings.parsed_extra_public_keys().items():
            self._public_keys[extra_kid] = load_ed25519_public_key(extra_pem)

    @property
    def public_keys(self) -> dict[str, Ed25519PublicKey]:
        return dict(self._public_keys)

    def get_jwks(self) -> dict[str, object]:
        return {
            "keys": [
                ed25519_public_key_to_jwk(pub_key, kid=kid)
                for kid, pub_key in self._public_keys.items()
            ]
        }

    # ------------------------------------------------------------------
    # Internal Hospital Onboarding (Idempotent) & Lifecycle
    # ------------------------------------------------------------------

    @staticmethod
    def _hash_onboarding_payload(payload: InternalOnboardHospitalRequest) -> str:
        canonical = json.dumps(payload.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    async def onboard_hospital(
        self,
        db_session: AsyncSession,
        payload: InternalOnboardHospitalRequest,
        *,
        caller_service: str,
        idempotency_key: str | None,
        correlation_id: str | None = None,
    ) -> InternalOnboardHospitalResponse:
        """Atomically register hospital, initial primary branch, and bootstrap owner with strict idempotency."""
        cleaned_key = (idempotency_key or "").strip()
        if not cleaned_key or len(cleaned_key) > 128:
            raise ValidationException(
                "A valid Idempotency-Key header is required for hospital onboarding.",
                error_code="IDEMPOTENCY_KEY_REQUIRED",
            )

        req_hash = self._hash_onboarding_payload(payload)
        if db_session.bind and db_session.bind.dialect.name == "postgresql":
            await db_session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
                {"key": f"onboard:{cleaned_key}"},
            )
        existing_idem = await db_session.get(OnboardingIdempotency, cleaned_key)
        if existing_idem is not None:
            if existing_idem.request_hash != req_hash:
                raise ConflictException(
                    "Idempotency-Key already used with a different onboarding payload.",
                    error_code="IDEMPOTENCY_KEY_CONFLICT",
                )
            return InternalOnboardHospitalResponse.model_validate(existing_idem.response_snapshot)

        dup_code = await db_session.scalar(
            select(Hospital.id).where(
                func.lower(Hospital.code) == payload.code.lower(),
                Hospital.deleted_at.is_(None),
            )
        )
        if dup_code is not None:
            raise ConflictException(
                "A hospital with this code already exists.",
                error_code="TENANT_CODE_CONFLICT",
            )

        hospital = Hospital(
            code=payload.code,
            name=payload.name.strip(),
            legal_name=payload.legal_name.strip(),
            registration_number=payload.registration_number,
            status=payload.status,
            timezone=payload.timezone,
            country_code=payload.country_code,
            currency_code=payload.currency_code,
            subscription_tier=payload.subscription_tier,
            max_branches=payload.max_branches,
            max_users=payload.max_users,
            license_expires_at=payload.license_expires_at,
            settings=payload.settings,
        )
        db_session.add(hospital)
        try:
            await db_session.flush()
        except IntegrityError as exc:
            raise ConflictException(
                "Hospital registration conflicted with existing record.",
                error_code="TENANT_CODE_CONFLICT",
            ) from exc

        primary_branch = Branch(
            tenant_id=hospital.id,
            code=payload.initial_branch_code,
            name=payload.initial_branch_name.strip(),
            branch_type=BranchType.MAIN,
            status=BranchStatus.ACTIVE,
            timezone=hospital.timezone,
            is_primary=True,
            address=payload.initial_branch_address,
        )
        db_session.add(primary_branch)
        await db_session.flush()

        bootstrap_membership = TenantMembership(
            tenant_id=hospital.id,
            user_id=payload.bootstrap_owner_user_id,
            status=MembershipStatus.ACTIVE,
            all_branches=True,
            is_bootstrap_owner=True,
            membership_version=1,
        )
        db_session.add(bootstrap_membership)
        await db_session.flush()

        for cfg_in in payload.default_numbering_configs:
            db_session.add(
                NumberingConfig(
                    tenant_id=hospital.id,
                    entity_type=cfg_in.entity_type,
                    prefix=cfg_in.prefix,
                    separator=cfg_in.separator,
                    padding_length=cfg_in.padding_length,
                    include_branch_code=cfg_in.include_branch_code,
                    include_year=cfg_in.include_year,
                    reset_frequency=cfg_in.reset_frequency,
                )
            )

        response = InternalOnboardHospitalResponse(
            hospital=self._to_hospital_public(hospital),
            primary_branch=self._to_branch_public(primary_branch),
            bootstrap_membership=self._to_membership_public(bootstrap_membership, []),
        )
        db_session.add(
            OnboardingIdempotency(
                idempotency_key=cleaned_key,
                request_hash=req_hash,
                hospital_id=hospital.id,
                response_snapshot=response.model_dump(mode="json"),
            )
        )
        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.hospital.registered.v1",
                tenant_id=hospital.id,
                correlation_id=correlation_id,
                payload={
                    "hospital_id": str(hospital.id),
                    "code": hospital.code,
                    "status": hospital.status.value,
                    "primary_branch_id": str(primary_branch.id),
                    "provisioned_by": caller_service,
                },
            )
        )
        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.membership.granted.v1",
                tenant_id=hospital.id,
                correlation_id=correlation_id,
                payload={
                    "tenant_id": str(hospital.id),
                    "user_id": str(bootstrap_membership.user_id),
                    "all_branches": True,
                    "is_bootstrap_owner": True,
                    "membership_version": 1,
                },
            )
        )
        await db_session.flush()
        return response

    async def get_hospital_internal(self, db_session: AsyncSession, tenant_id: UUID) -> HospitalPublic:
        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == tenant_id, Hospital.deleted_at.is_(None))
        )
        if hospital is None:
            raise NotFoundException("Hospital not found.", error_code="TENANT_NOT_FOUND")
        return self._to_hospital_public(hospital)

    async def update_hospital_lifecycle(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        tenant_id: UUID,
        payload: InternalLifecycleRequest,
        caller_service: str,
        correlation_id: str | None = None,
    ) -> HospitalPublic:
        """Transition hospital lifecycle and immediately synchronize fail-closed Redis tenant gate."""
        hospital = await db_session.scalar(
            select(Hospital)
            .where(Hospital.id == tenant_id, Hospital.deleted_at.is_(None))
            .with_for_update()
        )
        if hospital is None:
            raise NotFoundException("Hospital not found.", error_code="TENANT_NOT_FOUND")

        if payload.status != hospital.status:
            allowed = _ALLOWED_LIFECYCLE_TRANSITIONS.get(hospital.status, set())
            if payload.status not in allowed:
                raise ConflictException(
                    f"Cannot transition hospital from '{hospital.status.value}' to '{payload.status.value}'.",
                    error_code="INVALID_LIFECYCLE_TRANSITION",
                )
            previous_status = hospital.status
            hospital.status = payload.status
            hospital.lifecycle_version += 1
            db_session.add(
                build_outbox_record(
                    TenantOutboxEvent,
                    event_name="tenant.hospital.lifecycle_changed.v1",
                    tenant_id=hospital.id,
                    correlation_id=correlation_id,
                    payload={
                        "tenant_id": str(hospital.id),
                        "previous_status": previous_status.value,
                        "new_status": hospital.status.value,
                        "lifecycle_version": hospital.lifecycle_version,
                        "reason": payload.reason,
                        "actor_service": caller_service,
                    },
                )
            )
            await db_session.flush()

        # Fail closed if Redis cannot record lifecycle gate prior to commit.
        min_h_ver = hospital.lifecycle_version if hospital.status == TenantStatus.ACTIVE else None
        await set_tenant_gate(
            redis_manager,
            tenant_id=hospital.id,
            min_version=min_h_ver,
            ttl_seconds=self._settings.TENANT_CONTEXT_TTL_SECONDS,
        )
        return self._to_hospital_public(hospital)

    async def verify_context_internal(
        self,
        db_session: AsyncSession,
        *,
        user_id: UUID,
        tenant_id: UUID,
        branch_id: UUID | None,
        redis_manager: RedisManager | None = None,
        jti: UUID | None = None,
        membership_version: int | None = None,
        hospital_version: int | None = None,
        branch_version: int | None = None,
        token_exp: int | None = None,
    ) -> InternalContextVerifyResponse:
        """Authoritatively verify context in PostgreSQL and reconstruct Redis gates on cache miss."""
        ttl = self._settings.TENANT_CONTEXT_TTL_SECONDS

        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == tenant_id, Hospital.deleted_at.is_(None))
        )
        if hospital is None or hospital.status != TenantStatus.ACTIVE:
            if redis_manager is not None:
                await set_tenant_gate(redis_manager, tenant_id=tenant_id, min_version=None, ttl_seconds=ttl)
            raise ForbiddenException(
                "Hospital tenant is not active.",
                error_code="TENANT_INACTIVE_OR_SUSPENDED",
            )
        if redis_manager is not None:
            await set_tenant_gate(
                redis_manager,
                tenant_id=hospital.id,
                min_version=hospital.lifecycle_version,
                ttl_seconds=ttl,
            )
        if hospital_version is not None and hospital_version < hospital.lifecycle_version:
            raise ForbiddenException(
                "Tenant context predates lifecycle reactivation and must be re-selected.",
                error_code="TENANT_CONTEXT_STALE",
            )

        membership = await db_session.scalar(
            select(TenantMembership).where(
                TenantMembership.tenant_id == tenant_id,
                TenantMembership.user_id == user_id,
            )
        )
        if membership is None or membership.status != MembershipStatus.ACTIVE:
            if redis_manager is not None:
                await set_membership_gate_revoked(
                    redis_manager,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    ttl_seconds=ttl,
                )
            if membership is None:
                raise ForbiddenException("Active tenant membership required.", error_code="MEMBERSHIP_REQUIRED")
            raise ForbiddenException("Tenant membership has been revoked.", error_code="MEMBERSHIP_REVOKED")
        if redis_manager is not None:
            await set_membership_gate_min_ver(
                redis_manager,
                tenant_id=tenant_id,
                user_id=user_id,
                min_version=membership.membership_version,
                ttl_seconds=ttl,
            )
        if membership_version is not None and membership_version < membership.membership_version:
            raise ForbiddenException(
                "Tenant context version is stale and must be re-selected.",
                error_code="TENANT_CONTEXT_STALE",
            )

        if branch_id is not None:
            branch = await db_session.scalar(
                select(Branch).where(
                    Branch.id == branch_id,
                    Branch.tenant_id == tenant_id,
                    Branch.deleted_at.is_(None),
                )
            )
            if branch is None:
                raise ForbiddenException("Branch not accessible in target hospital.", error_code="BRANCH_ACCESS_DENIED")
            if branch.status != BranchStatus.ACTIVE:
                if redis_manager is not None:
                    await set_branch_gate(redis_manager, branch_id=branch.id, min_version=None, ttl_seconds=ttl)
                raise ForbiddenException("Selected hospital branch is not active.", error_code="BRANCH_INACTIVE")
            if redis_manager is not None:
                await set_branch_gate(
                    redis_manager,
                    branch_id=branch.id,
                    min_version=branch.lifecycle_version,
                    ttl_seconds=ttl,
                )
            if branch_version is not None and branch_version < branch.lifecycle_version:
                raise ForbiddenException(
                    "Tenant context predates branch reactivation and must be re-selected.",
                    error_code="TENANT_CONTEXT_STALE",
                )
            if not membership.all_branches:
                has_branch = await db_session.scalar(
                    select(BranchMembership.id).where(
                        BranchMembership.membership_id == membership.id,
                        BranchMembership.branch_id == branch_id,
                    )
                )
                if has_branch is None:
                    raise ForbiddenException("User lacks access to the selected branch.", error_code="BRANCH_ACCESS_DENIED")
        elif not membership.all_branches:
            raise ForbiddenException(
                "Branch selection is required for this membership.",
                error_code="BRANCH_CONTEXT_REQUIRED",
            )

        if jti is not None:
            remaining_ttl = ttl
            if token_exp is not None:
                remaining_ttl = max(1, min(ttl, int(token_exp) - int(datetime.now(UTC).timestamp())))
            revoked_row = await db_session.scalar(
                select(RevokedContextToken).where(
                    RevokedContextToken.jti == jti,
                    RevokedContextToken.tenant_id == tenant_id,
                )
            )
            if revoked_row is not None:
                if redis_manager is not None:
                    await revoke_tenant_context_jti(redis_manager, jti=jti, ttl_seconds=remaining_ttl)
                raise ForbiddenException("Tenant context token has been revoked.", error_code="TENANT_CONTEXT_REVOKED")
            if redis_manager is not None:
                await set_issued_context_token(redis_manager, jti=jti, ttl_seconds=remaining_ttl)

        return InternalContextVerifyResponse(
            valid=True,
            all_branches=membership.all_branches,
            is_bootstrap_owner=membership.is_bootstrap_owner,
            membership_version=membership.membership_version,
        )

    # ------------------------------------------------------------------
    # Discovery & Signed X-Tenant-Context Token Selection
    # ------------------------------------------------------------------

    async def list_my_tenants(self, db_session: AsyncSession, *, user_id: UUID) -> list[MyTenantItem]:
        """List active hospitals and accessible active branches for the authenticated caller."""
        hospitals = list(
            (
                await db_session.scalars(
                    select(Hospital)
                    .where(Hospital.status == TenantStatus.ACTIVE, Hospital.deleted_at.is_(None))
                    .order_by(Hospital.name.asc())
                )
            ).all()
        )
        if not hospitals:
            return []

        memberships = list(
            (
                await db_session.scalars(
                    select(TenantMembership).where(
                        TenantMembership.user_id == user_id,
                        TenantMembership.status == MembershipStatus.ACTIVE,
                    )
                )
            ).all()
        )
        membership_by_tenant = {m.tenant_id: m for m in memberships}

        branches = list(
            (
                await db_session.scalars(
                    select(Branch)
                    .where(Branch.status == BranchStatus.ACTIVE, Branch.deleted_at.is_(None))
                    .order_by(Branch.is_primary.desc(), Branch.name.asc())
                )
            ).all()
        )
        branches_by_tenant: dict[UUID, list[BranchPublic]] = {}
        for branch in branches:
            branches_by_tenant.setdefault(branch.tenant_id, []).append(self._to_branch_public(branch))

        items: list[MyTenantItem] = []
        for hospital in hospitals:
            membership = membership_by_tenant.get(hospital.id)
            if membership is None:
                continue
            items.append(
                MyTenantItem(
                    hospital=self._to_hospital_public(hospital),
                    membership_status=membership.status.value,
                    all_branches=membership.all_branches,
                    is_bootstrap_owner=membership.is_bootstrap_owner,
                    membership_version=membership.membership_version,
                    accessible_branches=branches_by_tenant.get(hospital.id, []),
                )
            )
        return items

    async def select_context(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        user_id: UUID,
        session_id: UUID,
        payload: ContextSelectRequest,
        correlation_id: str | None = None,
    ) -> TenantContextTokenResponse:
        """Verify membership + branch entitlement, reconcile Redis gate if needed, and issue context token."""
        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == payload.tenant_id, Hospital.deleted_at.is_(None))
        )
        if hospital is None:
            raise ForbiddenException(
                "Hospital tenant not accessible or does not exist.",
                error_code="TENANT_INACTIVE_OR_SUSPENDED",
            )
        if hospital.status != TenantStatus.ACTIVE:
            raise ForbiddenException(
                "Hospital tenant is not active.",
                error_code="TENANT_INACTIVE_OR_SUSPENDED",
            )

        membership = await db_session.scalar(
            select(TenantMembership).where(
                TenantMembership.tenant_id == payload.tenant_id,
                TenantMembership.user_id == user_id,
                TenantMembership.status == MembershipStatus.ACTIVE,
            )
        )
        if membership is None:
            raise ForbiddenException(
                "Active membership in target hospital is required.",
                error_code="MEMBERSHIP_REQUIRED",
            )

        # Serialize concurrent context selection & lifecycle transitions safely before reading Redis gates.
        if db_session.bind and db_session.bind.dialect.name == "postgresql":
            await db_session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(hospital.id)},
            )

        locked_hospital = await db_session.scalar(
            select(Hospital)
            .where(Hospital.id == hospital.id, Hospital.deleted_at.is_(None))
            .with_for_update(read=True)
        )
        if locked_hospital is None or locked_hospital.status != TenantStatus.ACTIVE:
            raise ForbiddenException(
                "Hospital tenant is not active.",
                error_code="TENANT_INACTIVE_OR_SUSPENDED",
            )

        locked_membership = await db_session.scalar(
            select(TenantMembership)
            .where(
                TenantMembership.id == membership.id,
                TenantMembership.tenant_id == locked_hospital.id,
            )
            .with_for_update()
        )
        if locked_membership is None or locked_membership.status != MembershipStatus.ACTIVE:
            raise ForbiddenException(
                "Active membership in target hospital is required.",
                error_code="MEMBERSHIP_REQUIRED",
            )
        hospital = locked_hospital
        membership = locked_membership

        resolved_branch_id: UUID | None = payload.branch_id
        selected_branch: Branch | None = None
        if resolved_branch_id is not None:
            selected_branch = await self._verify_branch_membership(
                db_session,
                tenant_id=hospital.id,
                membership=membership,
                branch_id=resolved_branch_id,
                lock_for_share=True,
            )
        elif not membership.all_branches:
            if not payload.use_default_branch:
                raise ForbiddenException(
                    "Explicit branch selection is required for this membership.",
                    error_code="BRANCH_CONTEXT_REQUIRED",
                )
            selected_branch = await db_session.scalar(
                select(Branch)
                .join(BranchMembership, BranchMembership.branch_id == Branch.id)
                .where(
                    BranchMembership.membership_id == membership.id,
                    BranchMembership.is_default.is_(True),
                    Branch.status == BranchStatus.ACTIVE,
                    Branch.deleted_at.is_(None),
                )
                .with_for_update(read=True)
            )
            if selected_branch is None:
                raise ForbiddenException(
                    "No active default branch configured for this membership.",
                    error_code="BRANCH_CONTEXT_REQUIRED",
                )
            resolved_branch_id = selected_branch.id

        # Fail-closed verification against all Redis gates; never clear "revoked" from /context/select.
        member_revoked, redis_min_ver, tenant_revoked, branch_revoked = await read_context_gates(
            redis_manager,
            tenant_id=hospital.id,
            user_id=user_id,
            branch_id=resolved_branch_id,
        )
        if tenant_revoked:
            raise ForbiddenException(
                "Hospital tenant context is temporarily locked or suspended.",
                error_code="TENANT_INACTIVE_OR_SUSPENDED",
            )
        if branch_revoked:
            raise ForbiddenException(
                "Selected hospital branch context is inactive or suspended.",
                error_code="BRANCH_INACTIVE",
            )
        if member_revoked:
            raise ForbiddenException(
                "Tenant membership has been revoked.",
                error_code="MEMBERSHIP_REVOKED",
            )
        if redis_min_ver is not None and redis_min_ver > membership.membership_version:
            membership.membership_version = redis_min_ver + 1
            await db_session.flush()

        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.context.selected.v1",
                tenant_id=hospital.id,
                correlation_id=correlation_id,
                payload={
                    "tenant_id": str(hospital.id),
                    "branch_id": str(resolved_branch_id) if resolved_branch_id else None,
                    "user_id": str(user_id),
                    "membership_version": membership.membership_version,
                },
            )
        )
        await db_session.flush()

        token_str, jti = mint_tenant_context_token(
            user_id=user_id,
            session_id=session_id,
            tenant_id=hospital.id,
            branch_id=resolved_branch_id,
            membership_version=membership.membership_version,
            hospital_version=hospital.lifecycle_version,
            branch_version=selected_branch.lifecycle_version if selected_branch is not None else 0,
            private_key=self._private_key,
            kid=self._settings.TENANT_JWT_KEY_ID,
            issuer=self._settings.TENANT_JWT_ISSUER,
            audience=self._settings.TENANT_JWT_AUDIENCE,
            ttl_seconds=self._settings.TENANT_CONTEXT_TTL_SECONDS,
        )
        await populate_context_gates(
            redis_manager,
            jti=jti,
            tenant_id=hospital.id,
            user_id=user_id,
            membership_version=membership.membership_version,
            hospital_version=hospital.lifecycle_version,
            branch_id=resolved_branch_id,
            branch_version=selected_branch.lifecycle_version if selected_branch is not None else None,
            gate_ttl_seconds=self._settings.TENANT_CONTEXT_TTL_SECONDS,
            issued_ttl_seconds=self._settings.TENANT_CONTEXT_TTL_SECONDS,
        )
        return TenantContextTokenResponse(
            tenant_context_token=token_str,
            expires_in=self._settings.TENANT_CONTEXT_TTL_SECONDS,
            tenant_id=hospital.id,
            branch_id=resolved_branch_id,
            membership_version=membership.membership_version,
        )

    async def clear_context(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        raw_context_token: str | None,
        actor: ActorContext,
    ) -> None:
        """Persistously revoke a TenantContextToken JTI in PostgreSQL and Redis."""
        if not raw_context_token:
            return
        key_store = JWKSKeyStore(static_keys=self._public_keys)

        async def _verify_pg(
            *,
            user_id: UUID,
            tenant_id: UUID,
            branch_id: UUID | None,
            jti: UUID,
            membership_version: int,
            hospital_version: int,
            branch_version: int,
            token_exp: int,
        ) -> None:
            await self.verify_context_internal(
                db_session,
                redis_manager=redis_manager,
                user_id=user_id,
                tenant_id=tenant_id,
                branch_id=branch_id,
                jti=jti,
                membership_version=membership_version,
                hospital_version=hospital_version,
                branch_version=branch_version,
                token_exp=token_exp,
            )

        await validate_tenant_context_token(
            raw_context_token,
            actor=actor,
            key_store=key_store,
            redis_manager=redis_manager,
            issuer=self._settings.TENANT_JWT_ISSUER,
            audience=self._settings.TENANT_JWT_AUDIENCE,
            authoritative_verifier=_verify_pg,
        )
        claims = jwt.decode(raw_context_token, options={"verify_signature": False})
        jti_uuid = UUID(str(claims["jti"]))
        tenant_uuid = UUID(str(claims["tenant_id"]))
        exp_ts = int(claims["exp"])
        expires_at = datetime.fromtimestamp(exp_ts, tz=UTC)
        assert actor.user_id is not None

        if await db_session.get(RevokedContextToken, jti_uuid) is None:
            db_session.add(
                RevokedContextToken(
                    jti=jti_uuid,
                    tenant_id=tenant_uuid,
                    user_id=actor.user_id,
                    expires_at=expires_at,
                )
            )
            await db_session.flush()

        remaining_ttl = max(1, min(self._settings.TENANT_CONTEXT_TTL_SECONDS, exp_ts - int(datetime.now(UTC).timestamp())))
        await revoke_tenant_context_jti(
            redis_manager,
            jti=str(jti_uuid),
            ttl_seconds=remaining_ttl,
        )

    # ------------------------------------------------------------------
    # Tenant-Scoped Hospital Settings, Numbering, Branches, Facilities
    # ------------------------------------------------------------------

    async def get_current_hospital(self, db_session: AsyncSession, actor: ActorContext) -> HospitalPublic:
        await self._require_active_membership(
            db_session, actor, required_permission="tenant:hospital:read", resource_type="hospital"
        )
        assert actor.tenant_id is not None
        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == actor.tenant_id, Hospital.deleted_at.is_(None))
        )
        if hospital is None:
            raise NotFoundException("Hospital not found.", error_code="TENANT_NOT_FOUND")
        return self._to_hospital_public(hospital)

    async def update_current_hospital(
        self,
        db_session: AsyncSession,
        actor: ActorContext,
        payload: HospitalSettingsUpdateRequest,
        *,
        correlation_id: str | None = None,
    ) -> HospitalPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:hospital:update",
            resource_type="hospital",
            resource_id=actor.tenant_id,
        )
        assert actor.tenant_id is not None
        hospital = await db_session.scalar(
            select(Hospital)
            .where(Hospital.id == actor.tenant_id, Hospital.deleted_at.is_(None))
            .with_for_update()
        )
        if hospital is None:
            raise NotFoundException("Hospital not found.", error_code="TENANT_NOT_FOUND")

        if payload.name is not None:
            hospital.name = payload.name.strip()
        if payload.legal_name is not None:
            hospital.legal_name = payload.legal_name.strip()
        if payload.registration_number is not None:
            hospital.registration_number = payload.registration_number
        if payload.timezone is not None:
            hospital.timezone = payload.timezone
        if payload.country_code is not None:
            hospital.country_code = payload.country_code.strip().upper()
        if payload.currency_code is not None:
            hospital.currency_code = payload.currency_code.strip().upper()
        if payload.settings is not None:
            hospital.settings = dict(payload.settings)

        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.hospital.settings_updated.v1",
                tenant_id=hospital.id,
                correlation_id=correlation_id,
                payload={"tenant_id": str(hospital.id), "updated_by": str(actor.user_id)},
            )
        )
        await db_session.flush()
        return self._to_hospital_public(hospital)

    async def list_numbering_configs(
        self, db_session: AsyncSession, actor: ActorContext
    ) -> list[NumberingConfigPublic]:
        await self._require_active_membership(
            db_session, actor, required_permission="tenant:numbering:read", resource_type="numbering"
        )
        assert actor.tenant_id is not None
        rows = list(
            (
                await db_session.scalars(
                    select(NumberingConfig)
                    .where(NumberingConfig.tenant_id == actor.tenant_id)
                    .order_by(NumberingConfig.entity_type.asc())
                )
            ).all()
        )
        return [self._to_numbering_public(r) for r in rows]

    async def upsert_numbering_config(
        self,
        db_session: AsyncSession,
        actor: ActorContext,
        payload: NumberingConfigInput,
    ) -> NumberingConfigPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:numbering:manage",
            resource_type="numbering",
        )
        assert actor.tenant_id is not None
        existing = await db_session.scalar(
            select(NumberingConfig)
            .where(
                NumberingConfig.tenant_id == actor.tenant_id,
                NumberingConfig.entity_type == payload.entity_type,
            )
            .with_for_update()
        )
        if existing is None:
            existing = NumberingConfig(
                tenant_id=actor.tenant_id,
                entity_type=payload.entity_type,
                prefix=payload.prefix,
                separator=payload.separator,
                padding_length=payload.padding_length,
                include_branch_code=payload.include_branch_code,
                include_year=payload.include_year,
                reset_frequency=payload.reset_frequency,
            )
            db_session.add(existing)
        else:
            existing.prefix = payload.prefix
            existing.separator = payload.separator
            existing.padding_length = payload.padding_length
            existing.include_branch_code = payload.include_branch_code
            existing.include_year = payload.include_year
            existing.reset_frequency = payload.reset_frequency
        await db_session.flush()
        return self._to_numbering_public(existing)

    async def list_branches(self, db_session: AsyncSession, actor: ActorContext) -> list[BranchPublic]:
        membership = await self._require_active_membership(
            db_session, actor, required_permission="tenant:branch:read", resource_type="branch"
        )
        assert actor.tenant_id is not None
        stmt = (
            select(Branch)
            .where(Branch.tenant_id == actor.tenant_id, Branch.deleted_at.is_(None))
            .order_by(Branch.is_primary.desc(), Branch.name.asc())
        )
        if actor.branch_id is not None:
            stmt = stmt.where(Branch.id == actor.branch_id)
        elif not membership.all_branches:
            allowed_ids = (
                await db_session.scalars(
                    select(BranchMembership.branch_id).where(BranchMembership.membership_id == membership.id)
                )
            ).all()
            stmt = stmt.where(Branch.id.in_(list(allowed_ids)))
        rows = list((await db_session.scalars(stmt)).all())
        return [self._to_branch_public(r) for r in rows]

    async def create_branch(
        self,
        db_session: AsyncSession,
        actor: ActorContext,
        payload: BranchCreateRequest,
        *,
        correlation_id: str | None = None,
    ) -> BranchPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:branch:create",
            resource_type="branch",
        )
        assert actor.tenant_id is not None
        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == actor.tenant_id).with_for_update()
        )
        assert hospital is not None
        current_count = await db_session.scalar(
            select(func.count(Branch.id)).where(
                Branch.tenant_id == actor.tenant_id, Branch.deleted_at.is_(None)
            )
        )
        if int(current_count or 0) >= hospital.max_branches:
            raise ValidationException(
                "Maximum branch quota exceeded for this hospital plan.",
                error_code="QUOTA_EXCEEDED",
            )

        if payload.is_primary:
            prev_primary = await db_session.scalar(
                select(Branch)
                .where(
                    Branch.tenant_id == actor.tenant_id,
                    Branch.is_primary.is_(True),
                    Branch.deleted_at.is_(None),
                )
                .with_for_update()
            )
            if prev_primary is not None:
                prev_primary.is_primary = False
                await db_session.flush()

        branch = Branch(
            tenant_id=actor.tenant_id,
            code=payload.code,
            name=payload.name.strip(),
            branch_type=payload.branch_type,
            status=BranchStatus.ACTIVE,
            timezone=payload.timezone or hospital.timezone,
            is_primary=payload.is_primary,
            address=payload.address,
        )
        db_session.add(branch)
        try:
            await db_session.flush()
        except IntegrityError as exc:
            raise ConflictException(
                "A branch with this code already exists in the hospital.",
                error_code="BRANCH_CODE_CONFLICT",
            ) from exc

        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.branch.created.v1",
                tenant_id=actor.tenant_id,
                correlation_id=correlation_id,
                payload={"tenant_id": str(actor.tenant_id), "branch_id": str(branch.id), "code": branch.code},
            )
        )
        await db_session.flush()
        return self._to_branch_public(branch)

    async def update_branch(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        actor: ActorContext,
        branch_id: UUID,
        payload: BranchUpdateRequest,
        *,
        correlation_id: str | None = None,
    ) -> BranchPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:branch:update",
            resource_type="branch",
            resource_id=branch_id,
            branch_id=branch_id,
        )
        if actor.branch_id is not None and actor.branch_id != branch_id:
            raise ForbiddenException(
                "Caller context is scoped to a different branch.",
                error_code="BRANCH_SCOPE_MISMATCH",
            )

        assert actor.tenant_id is not None
        branch = await db_session.scalar(
            select(Branch)
            .where(Branch.id == branch_id, Branch.tenant_id == actor.tenant_id, Branch.deleted_at.is_(None))
            .with_for_update()
        )
        if branch is None:
            raise NotFoundException("Branch not found.", error_code="BRANCH_NOT_FOUND")

        status_changed = False
        if payload.name is not None:
            branch.name = payload.name.strip()
        if payload.branch_type is not None:
            branch.branch_type = payload.branch_type
        if payload.timezone is not None:
            branch.timezone = payload.timezone
        if payload.address is not None:
            branch.address = dict(payload.address)
        if payload.status is not None and payload.status != branch.status:
            if branch.is_primary and payload.status != BranchStatus.ACTIVE:
                raise ConflictException(
                    "Primary branch cannot be deactivated while designated primary.",
                    error_code="INVALID_LIFECYCLE_TRANSITION",
                )
            branch.status = payload.status
            branch.lifecycle_version += 1
            status_changed = True

        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.branch.updated.v1",
                tenant_id=branch.tenant_id,
                correlation_id=correlation_id,
                payload={
                    "tenant_id": str(branch.tenant_id),
                    "branch_id": str(branch.id),
                    "status": branch.status.value,
                    "lifecycle_version": branch.lifecycle_version,
                },
            )
        )
        await db_session.flush()

        if status_changed:
            min_b_ver = branch.lifecycle_version if branch.status == BranchStatus.ACTIVE else None
            await set_branch_gate(
                redis_manager,
                branch_id=branch.id,
                min_version=min_b_ver,
                ttl_seconds=self._settings.TENANT_CONTEXT_TTL_SECONDS,
            )

        return self._to_branch_public(branch)

    # Departments & Physical Facility Hierarchy
    async def list_departments(self, db_session: AsyncSession, actor: ActorContext) -> list[DepartmentPublic]:
        await self._require_active_membership(
            db_session, actor, required_permission="tenant:department:read", resource_type="department"
        )
        assert actor.tenant_id is not None
        stmt = (
            select(Department)
            .where(Department.tenant_id == actor.tenant_id, Department.deleted_at.is_(None))
            .order_by(Department.name.asc())
        )
        if actor.branch_id is not None:
            stmt = stmt.where((Department.branch_id == actor.branch_id) | (Department.branch_id.is_(None)))
        rows = list((await db_session.scalars(stmt)).all())
        return [self._to_department_public(r) for r in rows]

    async def create_department(
        self,
        db_session: AsyncSession,
        actor: ActorContext,
        payload: DepartmentCreateRequest,
        *,
        correlation_id: str | None = None,
    ) -> DepartmentPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:department:create",
            resource_type="department",
            branch_id=payload.branch_id,
        )
        assert actor.tenant_id is not None
        if payload.branch_id is not None:
            await self._require_active_branch(db_session, actor, payload.branch_id)
        elif actor.branch_id is not None:
            raise ForbiddenException(
                "Hospital-wide department creation requires tenant-wide context.",
                error_code="BRANCH_SCOPE_MISMATCH",
            )

        dept = Department(
            tenant_id=actor.tenant_id,
            branch_id=payload.branch_id,
            code=payload.code,
            name=payload.name.strip(),
            department_type=payload.department_type,
        )
        db_session.add(dept)
        try:
            await db_session.flush()
        except IntegrityError as exc:
            raise ConflictException(
                "Department with this code already exists in scope.",
                error_code="DEPARTMENT_CONFLICT",
            ) from exc

        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.department.created.v1",
                tenant_id=actor.tenant_id,
                correlation_id=correlation_id,
                payload={"tenant_id": str(actor.tenant_id), "department_id": str(dept.id)},
            )
        )
        await db_session.flush()
        return self._to_department_public(dept)

    async def update_department(
        self,
        db_session: AsyncSession,
        actor: ActorContext,
        department_id: UUID,
        payload: DepartmentUpdateRequest,
        *,
        correlation_id: str | None = None,
    ) -> DepartmentPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:department:update",
            resource_type="department",
            resource_id=department_id,
        )
        assert actor.tenant_id is not None
        dept = await db_session.scalar(
            select(Department)
            .where(
                Department.id == department_id,
                Department.tenant_id == actor.tenant_id,
                Department.deleted_at.is_(None),
            )
            .with_for_update()
        )
        if dept is None:
            raise NotFoundException("Department not found.", error_code="DEPARTMENT_NOT_FOUND")
        if dept.branch_id is not None:
            await self._require_active_branch(db_session, actor, dept.branch_id)
        elif actor.branch_id is not None:
            raise ForbiddenException(
                "Hospital-wide department updates require tenant-wide context.",
                error_code="BRANCH_SCOPE_MISMATCH",
            )

        if payload.name is not None:
            dept.name = payload.name.strip()
        if payload.department_type is not None:
            dept.department_type = payload.department_type
        if payload.is_active is not None:
            dept.is_active = payload.is_active

        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.department.updated.v1",
                tenant_id=dept.tenant_id,
                correlation_id=correlation_id,
                payload={"tenant_id": str(dept.tenant_id), "department_id": str(dept.id)},
            )
        )
        await db_session.flush()
        return self._to_department_public(dept)

    async def create_building(
        self, db_session: AsyncSession, actor: ActorContext, payload: BuildingCreateRequest
    ) -> BuildingPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:facility:manage",
            resource_type="building",
            branch_id=payload.branch_id,
        )
        await self._require_active_branch(db_session, actor, payload.branch_id)
        assert actor.tenant_id is not None
        row = Building(
            tenant_id=actor.tenant_id,
            branch_id=payload.branch_id,
            code=payload.code,
            name=payload.name.strip(),
        )
        db_session.add(row)
        try:
            await db_session.flush()
        except IntegrityError as exc:
            raise ConflictException("Building code already exists in branch.", error_code="FACILITY_CONFLICT") from exc
        return BuildingPublic(
            id=row.id, tenant_id=row.tenant_id, branch_id=row.branch_id, code=row.code, name=row.name, is_active=row.is_active
        )

    async def list_buildings(self, db_session: AsyncSession, actor: ActorContext) -> list[BuildingPublic]:
        await self._require_active_membership(
            db_session, actor, required_permission="tenant:facility:read", resource_type="building"
        )
        assert actor.tenant_id is not None
        stmt = select(Building).where(Building.tenant_id == actor.tenant_id).order_by(Building.name.asc())
        if actor.branch_id is not None:
            stmt = stmt.where(Building.branch_id == actor.branch_id)
        rows = list((await db_session.scalars(stmt)).all())
        return [
            BuildingPublic(id=r.id, tenant_id=r.tenant_id, branch_id=r.branch_id, code=r.code, name=r.name, is_active=r.is_active)
            for r in rows
        ]

    async def create_floor(
        self, db_session: AsyncSession, actor: ActorContext, payload: FloorCreateRequest
    ) -> FloorPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:facility:manage",
            resource_type="floor",
            branch_id=payload.branch_id,
        )
        await self._require_active_branch(db_session, actor, payload.branch_id)
        assert actor.tenant_id is not None
        building = await db_session.scalar(
            select(Building).where(Building.id == payload.building_id, Building.branch_id == payload.branch_id)
        )
        if building is None:
            raise NotFoundException("Building not found in target branch.")
        row = Floor(
            tenant_id=actor.tenant_id,
            branch_id=payload.branch_id,
            building_id=payload.building_id,
            floor_number=payload.floor_number,
            name=payload.name.strip(),
        )
        db_session.add(row)
        try:
            await db_session.flush()
        except IntegrityError as exc:
            raise ConflictException("Floor number already exists in building.", error_code="FACILITY_CONFLICT") from exc
        return FloorPublic(
            id=row.id,
            tenant_id=row.tenant_id,
            branch_id=row.branch_id,
            building_id=row.building_id,
            floor_number=row.floor_number,
            name=row.name,
            is_active=row.is_active,
        )

    async def create_ward(
        self, db_session: AsyncSession, actor: ActorContext, payload: WardCreateRequest
    ) -> WardPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:facility:manage",
            resource_type="ward",
            branch_id=payload.branch_id,
        )
        await self._require_active_branch(db_session, actor, payload.branch_id)
        assert actor.tenant_id is not None
        floor = await db_session.scalar(
            select(Floor).where(Floor.id == payload.floor_id, Floor.branch_id == payload.branch_id)
        )
        if floor is None:
            raise NotFoundException("Floor not found in target branch.")
        if payload.department_id is not None:
            dept = await db_session.scalar(
                select(Department).where(Department.id == payload.department_id, Department.deleted_at.is_(None))
            )
            if dept is None:
                raise NotFoundException("Department not found.", error_code="DEPARTMENT_NOT_FOUND")
            if dept.branch_id is not None and dept.branch_id != payload.branch_id:
                raise ValidationException("Department belongs to a different branch.")

        row = Ward(
            tenant_id=actor.tenant_id,
            branch_id=payload.branch_id,
            floor_id=payload.floor_id,
            department_id=payload.department_id,
            code=payload.code,
            name=payload.name.strip(),
            ward_type=payload.ward_type.strip().lower(),
        )
        db_session.add(row)
        try:
            await db_session.flush()
        except IntegrityError as exc:
            raise ConflictException("Ward code already exists in branch.", error_code="FACILITY_CONFLICT") from exc
        return WardPublic(
            id=row.id,
            tenant_id=row.tenant_id,
            branch_id=row.branch_id,
            floor_id=row.floor_id,
            department_id=row.department_id,
            code=row.code,
            name=row.name,
            ward_type=row.ward_type,
            is_active=row.is_active,
        )

    async def create_room(
        self, db_session: AsyncSession, actor: ActorContext, payload: RoomCreateRequest
    ) -> RoomPublic:
        await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:facility:manage",
            resource_type="room",
            branch_id=payload.branch_id,
        )
        await self._require_active_branch(db_session, actor, payload.branch_id)
        assert actor.tenant_id is not None
        ward = await db_session.scalar(
            select(Ward).where(Ward.id == payload.ward_id, Ward.branch_id == payload.branch_id)
        )
        if ward is None:
            raise NotFoundException("Ward not found in target branch.")
        row = Room(
            tenant_id=actor.tenant_id,
            branch_id=payload.branch_id,
            ward_id=payload.ward_id,
            room_number=payload.room_number.strip(),
            room_type=payload.room_type.strip().lower(),
            capacity=payload.capacity,
        )
        db_session.add(row)
        try:
            await db_session.flush()
        except IntegrityError as exc:
            raise ConflictException("Room number already exists in ward.", error_code="FACILITY_CONFLICT") from exc
        return RoomPublic(
            id=row.id,
            tenant_id=row.tenant_id,
            branch_id=row.branch_id,
            ward_id=row.ward_id,
            room_number=row.room_number,
            room_type=row.room_type,
            capacity=row.capacity,
            is_active=row.is_active,
        )

    # ------------------------------------------------------------------
    # Membership Management (Temporary Owner Guard + Anti-Escalation)
    # ------------------------------------------------------------------

    async def list_memberships(self, db_session: AsyncSession, actor: ActorContext) -> list[MembershipPublic]:
        await self._require_active_membership(
            db_session, actor, required_permission="tenant:membership:read", resource_type="membership"
        )
        assert actor.tenant_id is not None
        members = list(
            (
                await db_session.scalars(
                    select(TenantMembership)
                    .where(
                        TenantMembership.tenant_id == actor.tenant_id,
                        TenantMembership.status != MembershipStatus.REMOVED,
                    )
                    .order_by(TenantMembership.created_at.asc())
                )
            ).all()
        )
        if not members:
            return []
        bms = list(
            (
                await db_session.scalars(
                    select(BranchMembership).where(BranchMembership.tenant_id == actor.tenant_id)
                )
            ).all()
        )
        bms_by_mid: dict[UUID, list[BranchMembershipPublic]] = {}
        for bm in bms:
            bms_by_mid.setdefault(bm.membership_id, []).append(
                BranchMembershipPublic(branch_id=bm.branch_id, is_default=bm.is_default)
            )
        return [self._to_membership_public(m, bms_by_mid.get(m.id, [])) for m in members]

    async def add_membership(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        actor: ActorContext,
        payload: MembershipCreateRequest,
        *,
        correlation_id: str | None = None,
    ) -> MembershipPublic:
        caller_membership = await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:membership:grant",
            resource_type="membership",
        )
        assert actor.tenant_id is not None

        if payload.all_branches and not caller_membership.all_branches:
            raise ForbiddenException(
                "Caller without all_branches scope cannot grant all_branches membership.",
                error_code="PRIVILEGE_ESCALATION_DENIED",
            )
        await self._enforce_branch_assignment_bounds(
            db_session,
            actor=actor,
            caller_membership=caller_membership,
            all_branches=payload.all_branches,
            branch_ids=payload.branch_ids,
            default_branch_id=payload.default_branch_id,
        )

        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == actor.tenant_id).with_for_update()
        )
        assert hospital is not None
        active_users = await db_session.scalar(
            select(func.count(TenantMembership.id)).where(
                TenantMembership.tenant_id == actor.tenant_id,
                TenantMembership.status != MembershipStatus.REMOVED,
            )
        )
        if int(active_users or 0) >= hospital.max_users:
            raise ValidationException("Maximum user quota exceeded for hospital.", error_code="QUOTA_EXCEEDED")

        existing = await db_session.scalar(
            select(TenantMembership).where(
                TenantMembership.tenant_id == actor.tenant_id,
                TenantMembership.user_id == payload.user_id,
                TenantMembership.status != MembershipStatus.REMOVED,
            )
        )
        if existing is not None:
            raise ConflictException(
                "User already has an active or suspended membership in this hospital.",
                error_code="MEMBERSHIP_ALREADY_EXISTS",
            )

        membership = TenantMembership(
            tenant_id=actor.tenant_id,
            user_id=payload.user_id,
            status=MembershipStatus.ACTIVE,
            all_branches=payload.all_branches,
            is_bootstrap_owner=False,  # Public creation never promotes bootstrap owner.
            membership_version=1,
        )
        db_session.add(membership)
        await db_session.flush()

        assigned = await self._replace_branch_memberships(
            db_session,
            tenant_id=actor.tenant_id,
            membership_id=membership.id,
            branch_ids=payload.branch_ids if not payload.all_branches else [],
            default_branch_id=payload.default_branch_id,
        )

        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.membership.granted.v1",
                tenant_id=actor.tenant_id,
                correlation_id=correlation_id,
                payload={
                    "tenant_id": str(actor.tenant_id),
                    "user_id": str(membership.user_id),
                    "all_branches": membership.all_branches,
                    "is_bootstrap_owner": False,
                    "membership_version": membership.membership_version,
                },
            )
        )
        await db_session.flush()
        # Write min_ver=1 cleanly (validates Redis is healthy prior to commit).
        await set_membership_gate_min_ver(
            redis_manager,
            tenant_id=actor.tenant_id,
            user_id=membership.user_id,
            min_version=membership.membership_version,
            ttl_seconds=self._settings.TENANT_CONTEXT_TTL_SECONDS,
        )
        return self._to_membership_public(membership, assigned)

    async def update_membership(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        actor: ActorContext,
        target_user_id: UUID,
        payload: MembershipUpdateRequest,
        *,
        correlation_id: str | None = None,
    ) -> MembershipPublic:
        caller_membership = await self._require_active_membership(
            db_session,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:membership:update",
            resource_type="membership",
        )
        assert actor.tenant_id is not None

        membership = await db_session.scalar(
            select(TenantMembership)
            .where(
                TenantMembership.tenant_id == actor.tenant_id,
                TenantMembership.user_id == target_user_id,
                TenantMembership.status != MembershipStatus.REMOVED,
            )
            .with_for_update()
        )
        if membership is None:
            raise NotFoundException("Tenant membership not found.")

        if membership.is_bootstrap_owner and (
            payload.status in {MembershipStatus.SUSPENDED, MembershipStatus.REMOVED}
            or payload.all_branches is False
            or payload.branch_ids is not None
        ):
            raise ForbiddenException(
                "Bootstrap owner memberships cannot be suspended, removed, or restricted via public endpoints.",
                error_code="BOOTSTRAP_OWNER_IMMUTABLE",
            )

        if payload.all_branches is True and not caller_membership.all_branches:
            raise ForbiddenException(
                "Caller without all_branches scope cannot grant all_branches membership.",
                error_code="PRIVILEGE_ESCALATION_DENIED",
            )

        next_all_branches = payload.all_branches if payload.all_branches is not None else membership.all_branches
        next_branch_ids = payload.branch_ids
        if next_branch_ids is not None or payload.all_branches is not None:
            effective_ids = (
                next_branch_ids
                if next_branch_ids is not None
                else [
                    r.branch_id
                    for r in (
                        await db_session.scalars(
                            select(BranchMembership).where(BranchMembership.membership_id == membership.id)
                        )
                    ).all()
                ]
            )
            await self._enforce_branch_assignment_bounds(
                db_session,
                actor=actor,
                caller_membership=caller_membership,
                all_branches=next_all_branches,
                branch_ids=effective_ids,
                default_branch_id=payload.default_branch_id,
            )

        if payload.status is not None:
            membership.status = payload.status
        if payload.all_branches is not None:
            membership.all_branches = payload.all_branches

        membership.membership_version += 1

        if payload.branch_ids is not None:
            assigned = await self._replace_branch_memberships(
                db_session,
                tenant_id=actor.tenant_id,
                membership_id=membership.id,
                branch_ids=payload.branch_ids if not membership.all_branches else [],
                default_branch_id=payload.default_branch_id,
            )
        elif membership.all_branches:
            assigned = await self._replace_branch_memberships(
                db_session,
                tenant_id=actor.tenant_id,
                membership_id=membership.id,
                branch_ids=[],
                default_branch_id=None,
            )
        else:
            existing_bms = list(
                (
                    await db_session.scalars(
                        select(BranchMembership).where(BranchMembership.membership_id == membership.id)
                    )
                ).all()
            )
            assigned = [BranchMembershipPublic(branch_id=b.branch_id, is_default=b.is_default) for b in existing_bms]

        event_name = (
            "tenant.membership.revoked.v1"
            if membership.status in {MembershipStatus.SUSPENDED, MembershipStatus.REMOVED}
            else "tenant.membership.updated.v1"
        )
        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name=event_name,
                tenant_id=actor.tenant_id,
                correlation_id=correlation_id,
                payload={
                    "tenant_id": str(actor.tenant_id),
                    "user_id": str(membership.user_id),
                    "status": membership.status.value,
                    "all_branches": membership.all_branches,
                    "membership_version": membership.membership_version,
                },
            )
        )
        await db_session.flush()

        # Fail closed if Redis gate update fails; bump min_ver on reactivation so old tokens remain invalid.
        if membership.status in {MembershipStatus.SUSPENDED, MembershipStatus.REMOVED}:
            await set_membership_gate_revoked(
                redis_manager,
                tenant_id=actor.tenant_id,
                user_id=membership.user_id,
                ttl_seconds=self._settings.TENANT_CONTEXT_TTL_SECONDS,
            )
        else:
            await set_membership_gate_min_ver(
                redis_manager,
                tenant_id=actor.tenant_id,
                user_id=membership.user_id,
                min_version=membership.membership_version,
                ttl_seconds=self._settings.TENANT_CONTEXT_TTL_SECONDS,
            )

        return self._to_membership_public(membership, assigned)

    async def remove_membership(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        actor: ActorContext,
        target_user_id: UUID,
        *,
        correlation_id: str | None = None,
    ) -> MembershipPublic:
        return await self.update_membership(
            db_session,
            redis_manager,
            actor,
            target_user_id,
            MembershipUpdateRequest(status=MembershipStatus.REMOVED),
            correlation_id=correlation_id,
        )

    # ------------------------------------------------------------------
    # Consumed Event Handling (`auth.user.status_changed.v1`)
    # ------------------------------------------------------------------

    async def handle_auth_event(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        envelope: EventEnvelope,
    ) -> None:
        """Idempotently consume `auth.user.status_changed.v1` and revoke suspended/deactivated users."""
        if await db_session.get(TenantProcessedEvent, envelope.event_id) is not None:
            return

        if envelope.event_name == "auth.user.status_changed.v1":
            new_status = str(envelope.payload.get("new_status", "")).lower()
            raw_uid = envelope.payload.get("user_id")
            if raw_uid and new_status in {"suspended", "deactivated"}:
                target_user_id = UUID(str(raw_uid))
                memberships = list(
                    (
                        await db_session.scalars(
                            select(TenantMembership)
                            .where(
                                TenantMembership.user_id == target_user_id,
                                TenantMembership.status == MembershipStatus.ACTIVE,
                            )
                            .with_for_update()
                        )
                    ).all()
                )
                for m in memberships:
                    m.status = MembershipStatus.SUSPENDED
                    m.membership_version += 1
                    db_session.add(
                        build_outbox_record(
                            TenantOutboxEvent,
                            event_name="tenant.membership.revoked.v1",
                            tenant_id=m.tenant_id,
                            correlation_id=envelope.correlation_id,
                            causation_id=envelope.event_id,
                            payload={
                                "tenant_id": str(m.tenant_id),
                                "user_id": str(m.user_id),
                                "status": MembershipStatus.SUSPENDED.value,
                                "reason": f"auth_status:{new_status}",
                                "membership_version": m.membership_version,
                            },
                        )
                    )
                await db_session.flush()
                for m in memberships:
                    await set_membership_gate_revoked(
                        redis_manager,
                        tenant_id=m.tenant_id,
                        user_id=m.user_id,
                        ttl_seconds=self._settings.TENANT_CONTEXT_TTL_SECONDS,
                    )
        elif envelope.event_name == "authorization.rollout.updated.v1":
            raw_tid = envelope.payload.get("tenant_id")
            new_mode = str(envelope.payload.get("enforcement_mode", "")).strip()
            raw_rver = envelope.payload.get("rollout_version")
            incoming_rver = int(raw_rver) if raw_rver is not None else 0
            if raw_tid and new_mode in ("bootstrap_only", "pdp_shadow_audit", "pdp_strict") and incoming_rver >= 1:
                tid = UUID(str(raw_tid))
                hospital = await db_session.scalar(
                    select(Hospital).where(Hospital.id == tid, Hospital.deleted_at.is_(None)).with_for_update()
                )
                if hospital is not None and incoming_rver > hospital.authz_rollout_version:
                    hospital.authz_enforcement_mode = new_mode
                    hospital.authz_rollout_version = incoming_rver
                    await db_session.flush()
        elif envelope.event_name == "platform.subscription.limits_updated.v1":
            raw_tid = envelope.payload.get("tenant_id")
            if raw_tid:
                tid = UUID(str(raw_tid))
                hospital = await db_session.scalar(
                    select(Hospital).where(Hospital.id == tid, Hospital.deleted_at.is_(None)).with_for_update()
                )
                if hospital is not None:
                    event_ts = (
                        envelope.timestamp.replace(tzinfo=UTC)
                        if envelope.timestamp.tzinfo is None
                        else envelope.timestamp.astimezone(UTC)
                    )
                    hosp_updated = (
                        hospital.updated_at.replace(tzinfo=UTC)
                        if hospital.updated_at.tzinfo is None
                        else hospital.updated_at.astimezone(UTC)
                    )
                    if event_ts >= hosp_updated:
                        if envelope.payload.get("subscription_tier"):
                            hospital.subscription_tier = str(envelope.payload["subscription_tier"])
                        if envelope.payload.get("max_branches") is not None:
                            hospital.max_branches = int(envelope.payload["max_branches"])
                        if envelope.payload.get("max_users") is not None:
                            hospital.max_users = int(envelope.payload["max_users"])
                        if "license_expires_at" in envelope.payload:
                            raw_exp = envelope.payload["license_expires_at"]
                            hospital.license_expires_at = datetime.fromisoformat(raw_exp) if raw_exp else None
                        await db_session.flush()

        db_session.add(
            TenantProcessedEvent(
                event_id=envelope.event_id,
                event_name=envelope.event_name,
            )
        )
        await db_session.flush()

    # ------------------------------------------------------------------
    # Internal Security & Helper Methods
    # ------------------------------------------------------------------

    async def verify_scope_internal(
        self, db_session: AsyncSession, *, payload: InternalScopeVerifyRequest
    ) -> InternalScopeVerifyResponse:
        """Verify tenant/branch/department active state and branch-department hierarchy."""
        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == payload.tenant_id, Hospital.deleted_at.is_(None))
        )
        if hospital is None or hospital.status != TenantStatus.ACTIVE:
            return InternalScopeVerifyResponse(valid=False, reason="Hospital tenant does not exist or is inactive.")

        if payload.branch_id is not None:
            branch = await db_session.scalar(
                select(Branch).where(
                    Branch.id == payload.branch_id,
                    Branch.tenant_id == payload.tenant_id,
                    Branch.deleted_at.is_(None),
                )
            )
            if branch is None or branch.status != BranchStatus.ACTIVE:
                return InternalScopeVerifyResponse(valid=False, reason="Target branch does not exist or is inactive.")

        if payload.department_id is not None:
            dept = await db_session.scalar(
                select(Department).where(
                    Department.id == payload.department_id,
                    Department.tenant_id == payload.tenant_id,
                    Department.deleted_at.is_(None),
                )
            )
            if dept is None or not dept.is_active:
                return InternalScopeVerifyResponse(valid=False, reason="Target department does not exist or is inactive.")
            if payload.branch_id is not None and dept.branch_id != payload.branch_id:
                return InternalScopeVerifyResponse(
                    valid=False,
                    reason="Target department does not belong to specified branch.",
                )

        if payload.user_id is not None:
            membership = await db_session.scalar(
                select(TenantMembership).where(
                    TenantMembership.tenant_id == payload.tenant_id,
                    TenantMembership.user_id == payload.user_id,
                    TenantMembership.status == MembershipStatus.ACTIVE,
                )
            )
            if membership is None:
                return InternalScopeVerifyResponse(valid=False, reason="User does not hold active hospital membership.")
            if payload.branch_id is not None and not membership.all_branches:
                bm = await db_session.scalar(
                    select(BranchMembership).where(
                        BranchMembership.membership_id == membership.id,
                        BranchMembership.branch_id == payload.branch_id,
                    )
                )
                if bm is None:
                    return InternalScopeVerifyResponse(
                        valid=False,
                        reason="User lacks active membership for the target branch.",
                    )
        return InternalScopeVerifyResponse(valid=True, reason=None)

    async def sync_rollout_mode_internal(
        self,
        db_session: AsyncSession,
        *,
        tenant_id: UUID,
        enforcement_mode: str,
        rollout_version: int = 1,
    ) -> dict[str, str]:
        """Durably persist monotonic authorization rollout enforcement mode on `tenant.hospitals`."""
        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == tenant_id, Hospital.deleted_at.is_(None)).with_for_update()
        )
        if hospital is None:
            raise NotFoundException("Hospital not found.", error_code="TENANT_NOT_FOUND")
        if rollout_version == hospital.authz_rollout_version and enforcement_mode == hospital.authz_enforcement_mode:
            return {
                "tenant_id": str(tenant_id),
                "enforcement_mode": hospital.authz_enforcement_mode,
                "rollout_version": str(hospital.authz_rollout_version),
            }
        if rollout_version <= hospital.authz_rollout_version:
            raise ConflictException(
                "Stale rollout version rejected.",
                error_code="STALE_ROLLOUT_VERSION",
            )
        hospital.authz_enforcement_mode = enforcement_mode
        hospital.authz_rollout_version = rollout_version
        await db_session.flush()
        return {
            "tenant_id": str(tenant_id),
            "enforcement_mode": enforcement_mode,
            "rollout_version": str(rollout_version),
        }

    async def update_hospital_limits_internal(
        self,
        db_session: AsyncSession,
        *,
        tenant_id: UUID,
        payload: InternalHospitalLimitsUpdateRequest,
        caller_service: str,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ) -> HospitalPublic:
        """Update hospital subscription limits/quotas from Platform with active-usage guard."""
        limits_ns = UUID("7b2e6f10-4f2d-4c88-8c9d-9e54b18f2201")
        req_hash = hashlib.sha256(
            json.dumps(payload.model_dump(mode="json"), sort_keys=True).encode("utf-8")
        ).hexdigest()[:24]
        idem_event_marker = f"tenant.limits:{req_hash}"

        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == tenant_id, Hospital.deleted_at.is_(None)).with_for_update()
        )
        if hospital is None:
            raise NotFoundException("Hospital not found.", error_code="TENANT_NOT_FOUND")

        if idempotency_key:
            idem_id = uuid5(limits_ns, f"limits:{tenant_id}:{idempotency_key}")
            existing_idem = await db_session.get(TenantProcessedEvent, idem_id)
            if existing_idem is not None:
                if existing_idem.event_name.startswith("tenant.limits:") and existing_idem.event_name != idem_event_marker:
                    raise ConflictException(
                        "Idempotency-Key reused with altered hospital limits payload.",
                        error_code="IDEMPOTENCY_KEY_CONFLICT",
                    )
                return self._to_hospital_public(hospital)

        branches_used = int(
            (
                await db_session.scalar(
                    select(func.count(Branch.id)).where(
                        Branch.tenant_id == tenant_id, Branch.deleted_at.is_(None)
                    )
                )
            )
            or 0
        )
        users_used = int(
            (
                await db_session.scalar(
                    select(func.count(TenantMembership.id)).where(
                        TenantMembership.tenant_id == tenant_id,
                        TenantMembership.status != MembershipStatus.REMOVED,
                    )
                )
            )
            or 0
        )

        if payload.enforce_active_usage:
            if payload.max_branches is not None and payload.max_branches < branches_used:
                raise ConflictException(
                    f"Cannot lower max_branches below active branches ({branches_used}).",
                    error_code="QUOTA_EXCEEDED",
                )
            if payload.max_users is not None and payload.max_users < users_used:
                raise ConflictException(
                    f"Cannot lower max_users below active memberships ({users_used}).",
                    error_code="QUOTA_EXCEEDED",
                )

        if payload.subscription_tier is not None:
            hospital.subscription_tier = payload.subscription_tier.strip().lower()
        if payload.max_branches is not None:
            hospital.max_branches = payload.max_branches
        if payload.max_users is not None:
            hospital.max_users = payload.max_users
        if payload.clear_license_expiry:
            hospital.license_expires_at = None
        elif payload.license_expires_at is not None:
            hospital.license_expires_at = payload.license_expires_at

        db_session.add(
            build_outbox_record(
                TenantOutboxEvent,
                event_name="tenant.hospital.settings_updated.v1",
                tenant_id=hospital.id,
                correlation_id=correlation_id,
                payload={
                    "tenant_id": str(hospital.id),
                    "subscription_tier": hospital.subscription_tier,
                    "max_branches": hospital.max_branches,
                    "max_users": hospital.max_users,
                    "license_expires_at": hospital.license_expires_at.isoformat() if hospital.license_expires_at else None,
                    "actor_service": caller_service,
                    "reason": payload.reason,
                },
            )
        )
        if idempotency_key:
            db_session.add(
                TenantProcessedEvent(
                    event_id=uuid5(limits_ns, f"limits:{tenant_id}:{idempotency_key}"),
                    event_name=idem_event_marker,
                )
            )
        await db_session.flush()
        return self._to_hospital_public(hospital)

    async def get_hospital_usage_internal(
        self,
        db_session: AsyncSession,
        *,
        tenant_id: UUID,
    ) -> InternalHospitalUsageResponse:
        """Return authoritative branch and membership usage counts for Platform reconciliation."""
        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == tenant_id, Hospital.deleted_at.is_(None))
        )
        if hospital is None:
            raise NotFoundException("Hospital not found.", error_code="TENANT_NOT_FOUND")

        branches_used = int(
            (
                await db_session.scalar(
                    select(func.count(Branch.id)).where(
                        Branch.tenant_id == tenant_id, Branch.deleted_at.is_(None)
                    )
                )
            )
            or 0
        )
        users_used = int(
            (
                await db_session.scalar(
                    select(func.count(TenantMembership.id)).where(
                        TenantMembership.tenant_id == tenant_id,
                        TenantMembership.status != MembershipStatus.REMOVED,
                    )
                )
            )
            or 0
        )
        return InternalHospitalUsageResponse(
            tenant_id=hospital.id,
            branches_active=branches_used,
            memberships_active=users_used,
            max_branches=hospital.max_branches,
            max_users=hospital.max_users,
            subscription_tier=hospital.subscription_tier,
            license_expires_at=hospital.license_expires_at,
        )

    async def _resolve_enforcement_mode(self, hospital: Hospital) -> str:
        """Resolve per-tenant enforcement mode without ever weakening `pdp_strict` or unverified states on outage."""
        import httpx

        if hospital.authz_enforcement_mode not in ("bootstrap_only", "pdp_shadow_audit", "pdp_strict"):
            raise ServiceUnavailableException(
                "Unknown hospital rollout enforcement mode; failing closed.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            )

        if self._settings.AUTHZ_ENFORCEMENT_MODE == "pdp_strict" or hospital.authz_enforcement_mode == "pdp_strict":
            return "pdp_strict"

        if not self._settings.AUTHZ_QUERY_ROLLOUT_STATE:
            if self._settings.AUTHZ_ENFORCEMENT_MODE == "pdp_shadow_audit":
                return "pdp_shadow_audit"
            return hospital.authz_enforcement_mode

        if self._authorization_client is None or not self._settings.SERVICE_PRIVATE_KEY_PEM:
            raise ServiceUnavailableException(
                "Authorization rollout state cannot be verified; failing closed.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            )

        svc_tok = mint_service_token(
            caller_service=self._settings.SERVICE_NAME,
            target_service="authorization",
            private_key=load_ed25519_private_key(self._settings.SERVICE_PRIVATE_KEY_PEM),
            kid=self._settings.SERVICE_KEY_ID,
            issuer=self._settings.SERVICE_TOKEN_ISSUER,
            ttl_seconds=30,
        )
        url = f"{self._settings.AUTHORIZATION_SERVICE_URL.rstrip('/')}/internal/v1/authorization/tenants/{hospital.id}/rollout"
        try:
            injected_client = getattr(self._authorization_client, "_http_client", None)
            if injected_client is not None:
                resp = await injected_client.get(url, headers={SERVICE_TOKEN_HEADER: f"Bearer {svc_tok}"})
            else:
                async with httpx.AsyncClient(timeout=1.5) as client:
                    resp = await client.get(url, headers={SERVICE_TOKEN_HEADER: f"Bearer {svc_tok}"})
            if resp.status_code == 200:
                data = resp.json().get("data") or {}
                mode = data.get("enforcement_mode")
                authz_rver = int(data.get("rollout_version") or 0)
                if mode not in ("bootstrap_only", "pdp_shadow_audit", "pdp_strict") or authz_rver < 1:
                    raise ServiceUnavailableException(
                        "Invalid authorization rollout state returned; failing closed.",
                        error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
                    )
                if authz_rver < hospital.authz_rollout_version:
                    raise ServiceUnavailableException(
                        "Conflicting stale authorization rollout version; failing closed.",
                        error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
                    )
                if authz_rver > hospital.authz_rollout_version:
                    hospital.authz_enforcement_mode = mode
                    hospital.authz_rollout_version = authz_rver
                return mode
            raise ServiceUnavailableException(
                "Authorization rollout endpoint failed; failing closed.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            )
        except (httpx.HTTPError, ValueError) as exc:
            raise ServiceUnavailableException(
                "Authorization service unavailable to verify rollout enforcement mode; failing closed.",
                error_code="AUTHZ_DEPENDENCY_UNAVAILABLE",
            ) from exc

    async def _require_active_membership(
        self,
        db_session: AsyncSession,
        actor: ActorContext,
        *,
        require_bootstrap_owner: bool = False,
        required_permission: str | None = None,
        resource_type: str | None = None,
        resource_id: UUID | None = None,
        branch_id: UUID | None = None,
    ) -> TenantMembership:
        if actor.tenant_id is None or actor.user_id is None:
            raise ForbiddenException("Verified tenant context is required.", error_code="TENANT_CONTEXT_REQUIRED")
        hospital = await db_session.scalar(
            select(Hospital).where(Hospital.id == actor.tenant_id, Hospital.deleted_at.is_(None))
        )
        if hospital is None or hospital.status != TenantStatus.ACTIVE:
            raise ForbiddenException("Hospital tenant is not active.", error_code="TENANT_INACTIVE_OR_SUSPENDED")

        membership = await db_session.scalar(
            select(TenantMembership).where(
                TenantMembership.tenant_id == actor.tenant_id,
                TenantMembership.user_id == actor.user_id,
                TenantMembership.status == MembershipStatus.ACTIVE,
            )
        )
        if membership is None:
            raise ForbiddenException("Active hospital membership is required.", error_code="MEMBERSHIP_REQUIRED")

        mode = await self._resolve_enforcement_mode(hospital)
        if mode == "pdp_strict" and required_permission is not None:
            if self._authorization_client is None:
                raise ServiceUnavailableException("Authorization PEP client is unavailable.")
            await self._authorization_client.evaluate(
                actor=actor,
                action=required_permission,
                resource=ResourceContext(
                    type=resource_type or "tenant",
                    id=resource_id,
                    tenant_id=actor.tenant_id,
                    branch_id=branch_id or actor.branch_id,
                ),
                sign_resource_assertion=True,
            )
            return membership

        if mode == "pdp_shadow_audit" and required_permission is not None and self._authorization_client is not None:
            try:
                await self._authorization_client.evaluate(
                    actor=actor,
                    action=required_permission,
                    resource=ResourceContext(
                        type=resource_type or "tenant",
                        id=resource_id,
                        tenant_id=actor.tenant_id,
                        branch_id=branch_id or actor.branch_id,
                    ),
                    sign_resource_assertion=True,
                )
            except (ForbiddenException, ServiceUnavailableException) as exc:
                logger.warning(
                    "Shadow-audit PDP parity divergence during controlled rollout",
                    extra={"permission": required_permission, "error_type": type(exc).__name__},
                )

        if require_bootstrap_owner and not membership.is_bootstrap_owner:
            raise ForbiddenException(
                "Bootstrap owner privileges are required until Module 3 Authorization.",
                error_code="BOOTSTRAP_OWNER_REQUIRED",
            )
        return membership

    async def _require_active_branch(
        self, db_session: AsyncSession, actor: ActorContext, branch_id: UUID
    ) -> Branch:
        if actor.branch_id is not None and actor.branch_id != branch_id:
            raise ForbiddenException(
                "Caller context is restricted to a different branch.",
                error_code="BRANCH_SCOPE_MISMATCH",
            )
        branch = await db_session.scalar(
            select(Branch).where(Branch.id == branch_id, Branch.deleted_at.is_(None))
        )
        if branch is None:
            raise NotFoundException("Branch not found.", error_code="BRANCH_NOT_FOUND")
        if branch.status != BranchStatus.ACTIVE:
            raise ForbiddenException(
                "Target hospital branch is inactive or in maintenance.",
                error_code="BRANCH_INACTIVE",
            )
        return branch

    async def _verify_branch_membership(
        self,
        db_session: AsyncSession,
        *,
        tenant_id: UUID,
        membership: TenantMembership,
        branch_id: UUID,
        lock_for_share: bool = False,
    ) -> Branch:
        stmt = select(Branch).where(
            Branch.id == branch_id,
            Branch.tenant_id == tenant_id,
            Branch.deleted_at.is_(None),
        )
        if lock_for_share:
            stmt = stmt.with_for_update(read=True)
        branch = await db_session.scalar(stmt)
        if branch is None:
            raise ForbiddenException("Branch not accessible in target hospital.", error_code="BRANCH_ACCESS_DENIED")
        if branch.status != BranchStatus.ACTIVE:
            raise ForbiddenException("Selected hospital branch is not active.", error_code="BRANCH_INACTIVE")
        if not membership.all_branches:
            has_branch = await db_session.scalar(
                select(BranchMembership.id).where(
                    BranchMembership.membership_id == membership.id,
                    BranchMembership.branch_id == branch_id,
                )
            )
            if has_branch is None:
                raise ForbiddenException("User lacks access to the selected branch.", error_code="BRANCH_ACCESS_DENIED")
        return branch

    async def _enforce_branch_assignment_bounds(
        self,
        db_session: AsyncSession,
        *,
        actor: ActorContext,
        caller_membership: TenantMembership,
        all_branches: bool,
        branch_ids: list[UUID],
        default_branch_id: UUID | None,
    ) -> None:
        if not all_branches and not branch_ids:
            raise ValidationException(
                "Explicit branch_ids must be provided when all_branches is false.",
                error_code="BRANCH_ASSIGNMENT_REQUIRED",
            )
        if default_branch_id is not None and not all_branches and default_branch_id not in branch_ids:
            raise ValidationException(
                "default_branch_id must be included in branch_ids.",
                error_code="INVALID_DEFAULT_BRANCH",
            )
        if branch_ids:
            assert actor.tenant_id is not None
            valid_branches = set(
                (
                    await db_session.scalars(
                        select(Branch.id).where(
                            Branch.tenant_id == actor.tenant_id,
                            Branch.id.in_(branch_ids),
                            Branch.deleted_at.is_(None),
                        )
                    )
                ).all()
            )
            if len(valid_branches) != len(set(branch_ids)):
                raise NotFoundException(
                    "One or more branch_ids do not belong to this hospital.",
                    error_code="BRANCH_NOT_FOUND",
                )
            if actor.branch_id is not None and any(bid != actor.branch_id for bid in branch_ids):
                raise ForbiddenException(
                    "Branch-scoped caller cannot grant access to other branches.",
                    error_code="PRIVILEGE_ESCALATION_DENIED",
                )
            if not caller_membership.all_branches:
                caller_allowed = set(
                    (
                        await db_session.scalars(
                            select(BranchMembership.branch_id).where(
                                BranchMembership.membership_id == caller_membership.id
                            )
                        )
                    ).all()
                )
                if not set(branch_ids).issubset(caller_allowed):
                    raise ForbiddenException(
                        "Caller cannot assign branches outside their own membership scope.",
                        error_code="PRIVILEGE_ESCALATION_DENIED",
                    )

    async def _replace_branch_memberships(
        self,
        db_session: AsyncSession,
        *,
        tenant_id: UUID,
        membership_id: UUID,
        branch_ids: list[UUID],
        default_branch_id: UUID | None,
    ) -> list[BranchMembershipPublic]:
        await db_session.execute(
            delete(BranchMembership).where(BranchMembership.membership_id == membership_id)
        )
        unique_ids = list(dict.fromkeys(branch_ids))
        eff_default = default_branch_id or (unique_ids[0] if unique_ids else None)
        assigned: list[BranchMembershipPublic] = []
        for bid in unique_ids:
            is_def = bid == eff_default
            db_session.add(
                BranchMembership(
                    tenant_id=tenant_id,
                    membership_id=membership_id,
                    branch_id=bid,
                    is_default=is_def,
                )
            )
            assigned.append(BranchMembershipPublic(branch_id=bid, is_default=is_def))
        await db_session.flush()
        return assigned

    @staticmethod
    def _to_hospital_public(h: Hospital) -> HospitalPublic:
        return HospitalPublic(
            id=h.id,
            code=h.code,
            name=h.name,
            legal_name=h.legal_name,
            registration_number=h.registration_number,
            status=h.status.value,
            timezone=h.timezone,
            country_code=h.country_code,
            currency_code=h.currency_code,
            subscription_tier=h.subscription_tier,
            max_branches=h.max_branches,
            max_users=h.max_users,
            license_expires_at=h.license_expires_at,
            settings=h.settings,
            created_at=h.created_at,
        )

    @staticmethod
    def _to_branch_public(b: Branch) -> BranchPublic:
        return BranchPublic(
            id=b.id,
            tenant_id=b.tenant_id,
            code=b.code,
            name=b.name,
            branch_type=b.branch_type.value,
            status=b.status.value,
            timezone=b.timezone,
            is_primary=b.is_primary,
            address=b.address,
            created_at=b.created_at,
        )

    @staticmethod
    def _to_department_public(d: Department) -> DepartmentPublic:
        return DepartmentPublic(
            id=d.id,
            tenant_id=d.tenant_id,
            branch_id=d.branch_id,
            code=d.code,
            name=d.name,
            department_type=d.department_type.value,
            is_active=d.is_active,
            created_at=d.created_at,
        )

    @staticmethod
    def _to_numbering_public(n: NumberingConfig) -> NumberingConfigPublic:
        return NumberingConfigPublic(
            id=n.id,
            tenant_id=n.tenant_id,
            entity_type=n.entity_type,
            prefix=n.prefix,
            separator=n.separator,
            padding_length=n.padding_length,
            include_branch_code=n.include_branch_code,
            include_year=n.include_year,
            reset_frequency=n.reset_frequency,
        )

    @staticmethod
    def _to_membership_public(
        m: TenantMembership, branches: list[BranchMembershipPublic]
    ) -> MembershipPublic:
        return MembershipPublic(
            id=m.id,
            tenant_id=m.tenant_id,
            user_id=m.user_id,
            status=m.status.value,
            all_branches=m.all_branches,
            is_bootstrap_owner=m.is_bootstrap_owner,
            membership_version=m.membership_version,
            branches=branches,
            created_at=m.created_at,
        )
