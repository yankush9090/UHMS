"""Public, tenant-scoped, and internal FastAPI routes for the `tenant` microservice."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from common.database import DatabaseManager
from common.exceptions import ForbiddenException, UnauthenticatedException
from common.logging import get_correlation_id
from common.redis import RedisManager
from common.security import TENANT_CONTEXT_HEADER, require_service_identity
from services.tenant.config import TenantSettings
from services.tenant.database import get_internal_db_session
from services.tenant.schemas import (
    BranchCreateRequest,
    BranchPublic,
    BranchUpdateRequest,
    BuildingCreateRequest,
    BuildingPublic,
    ContextClearRequest,
    ContextClearResponse,
    ContextSelectRequest,
    DepartmentCreateRequest,
    DepartmentPublic,
    DepartmentUpdateRequest,
    FloorCreateRequest,
    FloorPublic,
    HospitalPublic,
    HospitalSettingsUpdateRequest,
    InternalContextVerifyRequest,
    InternalContextVerifyResponse,
    InternalHospitalLimitsUpdateRequest,
    InternalHospitalUsageResponse,
    InternalLifecycleRequest,
    InternalOnboardHospitalRequest,
    InternalOnboardHospitalResponse,
    InternalRolloutSyncRequest,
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
from services.tenant.service import TenantService
from shared.context import ActorContext, reset_actor_context, set_actor_context
from shared.schemas import ApiResponse, success_response

public_router = APIRouter(prefix="/tenant", tags=["Tenant Management"])
internal_router = APIRouter(prefix="/internal/v1/tenant", tags=["Internal Tenant Management"])


def _get_tenant_service(request: Request) -> TenantService:
    return request.app.state.tenant_service


def _get_redis_manager(request: Request) -> RedisManager | None:
    return getattr(request.app.state, "redis_manager", None)


async def _bind_gateway_user(
    request: Request,
    actor: ActorContext = Depends(require_service_identity),
) -> ActorContext:
    """Require verified Gateway service token + signed user ActorContext."""
    if actor.actor_type != "user" or actor.user_id is None or actor.session_id is None:
        raise UnauthenticatedException("Authenticated user session is required.")
    request.state.actor_context = actor
    return actor


async def _require_tenant_scoped(
    actor: ActorContext = Depends(_bind_gateway_user),
) -> ActorContext:
    """Require verified tenant context inside the signed internal ActorContext assertion."""
    if actor.tenant_id is None:
        raise ForbiddenException("Verified tenant context is required.", error_code="TENANT_CONTEXT_REQUIRED")
    return actor


async def _get_actor_db_session(
    request: Request,
    actor: ActorContext = Depends(_bind_gateway_user),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield DB session bound transaction-locally to verified Gateway ActorContext."""
    db_manager: DatabaseManager | None = getattr(request.app.state, "db_manager", None)
    if db_manager is None:
        raise RuntimeError("DatabaseManager is not attached to application state.")
    async with db_manager.session(
        tenant_id=actor.tenant_id,
        user_id=actor.user_id,
        internal_service=False,
    ) as session:
        yield session


@public_router.get("/.well-known/jwks.json", summary="Public Tenant Ed25519 JWKS")
async def get_tenant_jwks(response: Response, request: Request) -> dict[str, object]:
    """Return active and overlapping TenantContextToken public verification keys."""
    response.headers["Cache-Control"] = "public, max-age=300"
    return _get_tenant_service(request).get_jwks()


@public_router.get(
    "/my-tenants",
    response_model=ApiResponse[list[MyTenantItem]],
    summary="List active hospitals and accessible branches for current user",
)
async def my_tenants(
    request: Request,
    actor: ActorContext = Depends(_bind_gateway_user),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[list[MyTenantItem]]:
    assert actor.user_id is not None
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).list_my_tenants(db_session, user_id=actor.user_id)
    return success_response(
        data,
        message="Accessible hospitals retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/context/select",
    response_model=ApiResponse[TenantContextTokenResponse],
    summary="Issue signed EdDSA X-Tenant-Context token for active membership",
)
async def select_context(
    body: ContextSelectRequest,
    request: Request,
    actor: ActorContext = Depends(_bind_gateway_user),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[TenantContextTokenResponse]:
    assert actor.user_id is not None and actor.session_id is not None
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).select_context(
        db_session,
        _get_redis_manager(request),
        user_id=actor.user_id,
        session_id=actor.session_id,
        payload=body,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        data,
        message="Tenant context selected.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/context/clear",
    response_model=ApiResponse[ContextClearResponse],
    summary="Revoke a previously issued TenantContextToken",
)
async def clear_context(
    request: Request,
    body: ContextClearRequest | None = None,
    raw_context: str | None = Header(default=None, alias=TENANT_CONTEXT_HEADER),
    actor: ActorContext = Depends(_bind_gateway_user),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[ContextClearResponse]:
    settings: TenantSettings = request.app.state.settings
    token_to_clear = (body.tenant_context_token if body and body.tenant_context_token else None) or raw_context
    await _get_tenant_service(request).clear_context(
        db_session,
        _get_redis_manager(request),
        raw_context_token=token_to_clear,
        actor=actor,
    )
    return success_response(
        ContextClearResponse(),
        message="Tenant context cleared.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.get(
    "/current",
    response_model=ApiResponse[HospitalPublic],
    summary="Get current hospital profile and configuration",
)
async def get_current_hospital(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[HospitalPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).get_current_hospital(db_session, actor)
    return success_response(
        data,
        message="Hospital profile retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.patch(
    "/current",
    response_model=ApiResponse[HospitalPublic],
    summary="Update current hospital profile and settings",
)
async def update_current_hospital(
    body: HospitalSettingsUpdateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[HospitalPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).update_current_hospital(
        db_session, actor, body, correlation_id=get_correlation_id()
    )
    return success_response(
        data,
        message="Hospital settings updated.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.get(
    "/numbering-configs",
    response_model=ApiResponse[list[NumberingConfigPublic]],
    summary="List hospital numbering configurations",
)
async def list_numbering_configs(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[list[NumberingConfigPublic]]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).list_numbering_configs(db_session, actor)
    return success_response(
        data,
        message="Numbering configurations retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.put(
    "/numbering-configs/{entity_type}",
    response_model=ApiResponse[NumberingConfigPublic],
    summary="Upsert hospital entity numbering configuration",
)
async def upsert_numbering_config(
    entity_type: str,
    body: NumberingConfigInput,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[NumberingConfigPublic]:
    settings: TenantSettings = request.app.state.settings
    normalized = body.model_copy(update={"entity_type": entity_type.strip().lower()})
    data = await _get_tenant_service(request).upsert_numbering_config(db_session, actor, normalized)
    return success_response(
        data,
        message="Numbering configuration saved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.get(
    "/branches",
    response_model=ApiResponse[list[BranchPublic]],
    summary="List hospital branches",
)
async def list_branches(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[list[BranchPublic]]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).list_branches(db_session, actor)
    return success_response(
        data,
        message="Branches retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/branches",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[BranchPublic],
    summary="Create hospital branch",
)
async def create_branch(
    body: BranchCreateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[BranchPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).create_branch(
        db_session, actor, body, correlation_id=get_correlation_id()
    )
    return success_response(
        data,
        message="Branch created.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.patch(
    "/branches/{branch_id}",
    response_model=ApiResponse[BranchPublic],
    summary="Update hospital branch",
)
async def update_branch(
    branch_id: UUID,
    body: BranchUpdateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[BranchPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).update_branch(
        db_session,
        _get_redis_manager(request),
        actor,
        branch_id,
        body,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        data,
        message="Branch updated.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.get(
    "/departments",
    response_model=ApiResponse[list[DepartmentPublic]],
    summary="List hospital/branch departments",
)
async def list_departments(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[list[DepartmentPublic]]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).list_departments(db_session, actor)
    return success_response(
        data,
        message="Departments retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/departments",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[DepartmentPublic],
    summary="Create hospital or branch department",
)
async def create_department(
    body: DepartmentCreateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[DepartmentPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).create_department(
        db_session, actor, body, correlation_id=get_correlation_id()
    )
    return success_response(
        data,
        message="Department created.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.patch(
    "/departments/{department_id}",
    response_model=ApiResponse[DepartmentPublic],
    summary="Update department",
)
async def update_department(
    department_id: UUID,
    body: DepartmentUpdateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[DepartmentPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).update_department(
        db_session, actor, department_id, body, correlation_id=get_correlation_id()
    )
    return success_response(
        data,
        message="Department updated.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.get(
    "/buildings",
    response_model=ApiResponse[list[BuildingPublic]],
    summary="List branch buildings",
)
async def list_buildings(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[list[BuildingPublic]]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).list_buildings(db_session, actor)
    return success_response(
        data,
        message="Buildings retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/buildings",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[BuildingPublic],
    summary="Create building in active branch",
)
async def create_building(
    body: BuildingCreateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[BuildingPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).create_building(db_session, actor, body)
    return success_response(
        data,
        message="Building created.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/floors",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[FloorPublic],
    summary="Create floor in active branch building",
)
async def create_floor(
    body: FloorCreateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[FloorPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).create_floor(db_session, actor, body)
    return success_response(
        data,
        message="Floor created.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/wards",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[WardPublic],
    summary="Create ward in active branch floor",
)
async def create_ward(
    body: WardCreateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[WardPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).create_ward(db_session, actor, body)
    return success_response(
        data,
        message="Ward created.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/rooms",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[RoomPublic],
    summary="Create room in active branch ward",
)
async def create_room(
    body: RoomCreateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[RoomPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).create_room(db_session, actor, body)
    return success_response(
        data,
        message="Room created.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.get(
    "/memberships",
    response_model=ApiResponse[list[MembershipPublic]],
    summary="List hospital memberships",
)
async def list_memberships(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[list[MembershipPublic]]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).list_memberships(db_session, actor)
    return success_response(
        data,
        message="Memberships retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/memberships",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[MembershipPublic],
    summary="Grant hospital and branch membership",
)
async def add_membership(
    body: MembershipCreateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[MembershipPublic]:
    settings: TenantSettings = request.app.state.settings
    token = set_actor_context(actor)
    try:
        data = await _get_tenant_service(request).add_membership(
            db_session,
            _get_redis_manager(request),
            actor,
            body,
            correlation_id=get_correlation_id(),
        )
    finally:
        reset_actor_context(token)
    return success_response(
        data,
        message="Membership granted.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.patch(
    "/memberships/{user_id}",
    response_model=ApiResponse[MembershipPublic],
    summary="Update hospital membership and branch scopes",
)
async def update_membership(
    user_id: UUID,
    body: MembershipUpdateRequest,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[MembershipPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).update_membership(
        db_session,
        _get_redis_manager(request),
        actor,
        user_id,
        body,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        data,
        message="Membership updated.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.delete(
    "/memberships/{user_id}",
    response_model=ApiResponse[MembershipPublic],
    summary="Remove hospital membership",
)
async def remove_membership(
    user_id: UUID,
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    db_session: AsyncSession = Depends(_get_actor_db_session),
) -> ApiResponse[MembershipPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).remove_membership(
        db_session,
        _get_redis_manager(request),
        actor,
        user_id,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        data,
        message="Membership removed.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


# ----------------------------------------------------------------------
# Internal Service-Only Endpoints (Blocked by Gateway)
# ----------------------------------------------------------------------


@internal_router.post(
    "/hospitals",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[InternalOnboardHospitalResponse],
    summary="Idempotent hospital onboarding with bootstrap owner (internal only)",
)
async def internal_onboard_hospital(
    body: InternalOnboardHospitalRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    caller: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_internal_db_session),
) -> ApiResponse[InternalOnboardHospitalResponse]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).onboard_hospital(
        db_session,
        body,
        caller_service=caller.service_name or "unknown",
        idempotency_key=idempotency_key,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        data,
        message="Hospital onboarded.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.get(
    "/hospitals/{tenant_id}",
    response_model=ApiResponse[HospitalPublic],
    summary="Internal hospital metadata lookup",
)
async def internal_get_hospital(
    tenant_id: UUID,
    request: Request,
    _: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_internal_db_session),
) -> ApiResponse[HospitalPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).get_hospital_internal(db_session, tenant_id)
    return success_response(
        data,
        message="Hospital retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.patch(
    "/hospitals/{tenant_id}/lifecycle",
    response_model=ApiResponse[HospitalPublic],
    summary="Internal hospital lifecycle transition",
)
async def internal_update_lifecycle(
    tenant_id: UUID,
    body: InternalLifecycleRequest,
    request: Request,
    caller: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_internal_db_session),
) -> ApiResponse[HospitalPublic]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).update_hospital_lifecycle(
        db_session,
        _get_redis_manager(request),
        tenant_id=tenant_id,
        payload=body,
        caller_service=caller.service_name or "unknown",
        correlation_id=get_correlation_id(),
    )
    return success_response(
        data,
        message="Hospital lifecycle updated.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.post(
    "/context/verify",
    response_model=ApiResponse[InternalContextVerifyResponse],
    summary="Internal verification of user tenant & branch membership",
)
async def internal_verify_context(
    body: InternalContextVerifyRequest,
    request: Request,
    _: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_internal_db_session),
) -> ApiResponse[InternalContextVerifyResponse]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).verify_context_internal(
        db_session,
        redis_manager=_get_redis_manager(request),
        user_id=body.user_id,
        tenant_id=body.tenant_id,
        branch_id=body.branch_id,
        jti=body.jti,
        membership_version=body.membership_version,
        hospital_version=body.hospital_version,
        branch_version=body.branch_version,
        token_exp=body.token_exp,
    )
    return success_response(
        data,
        message="Tenant context verified.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.post(
    "/scope/verify",
    response_model=ApiResponse[InternalScopeVerifyResponse],
    summary="Internal verification of tenant/branch/department/membership assignment scope",
)
async def internal_verify_scope(
    body: InternalScopeVerifyRequest,
    request: Request,
    _: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_internal_db_session),
) -> ApiResponse[InternalScopeVerifyResponse]:
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).verify_scope_internal(db_session, payload=body)
    return success_response(
        data,
        message="Tenant scope verified.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.put(
    "/hospitals/{tenant_id}/rollout",
    response_model=ApiResponse[dict[str, str]],
    summary="Persist authoritative authorization enforcement mode on hospital tenant",
)
async def internal_sync_rollout_mode(
    tenant_id: UUID,
    body: InternalRolloutSyncRequest,
    request: Request,
    caller: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_internal_db_session),
) -> ApiResponse[dict[str, str]]:
    if caller.service_name not in ("authorization", "platform"):
        raise ForbiddenException("Unauthorized caller for tenant rollout sync.", error_code="CALLER_SERVICE_UNTRUSTED")
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).sync_rollout_mode_internal(
        db_session,
        tenant_id=tenant_id,
        enforcement_mode=body.enforcement_mode,
        rollout_version=body.rollout_version,
    )
    return success_response(
        data,
        message="Hospital rollout mode updated.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.patch(
    "/hospitals/{tenant_id}/limits",
    response_model=ApiResponse[HospitalPublic],
    summary="Update hospital subscription limits from Platform control plane",
)
async def internal_update_hospital_limits(
    tenant_id: UUID,
    body: InternalHospitalLimitsUpdateRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    caller: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_internal_db_session),
) -> ApiResponse[HospitalPublic]:
    if caller.service_name not in ("platform", "tenant"):
        raise ForbiddenException("Unauthorized caller for tenant limits update.", error_code="CALLER_SERVICE_UNTRUSTED")
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).update_hospital_limits_internal(
        db_session,
        tenant_id=tenant_id,
        payload=body,
        caller_service=caller.service_name or "unknown",
        idempotency_key=idempotency_key,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        data,
        message="Hospital limits updated.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.get(
    "/hospitals/{tenant_id}/usage",
    response_model=ApiResponse[InternalHospitalUsageResponse],
    summary="Authoritative branch and user usage counts for Platform reconciliation",
)
async def internal_get_hospital_usage(
    tenant_id: UUID,
    request: Request,
    caller: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_internal_db_session),
) -> ApiResponse[InternalHospitalUsageResponse]:
    if caller.service_name not in ("platform", "tenant"):
        raise ForbiddenException("Unauthorized caller for tenant usage lookup.", error_code="CALLER_SERVICE_UNTRUSTED")
    settings: TenantSettings = request.app.state.settings
    data = await _get_tenant_service(request).get_hospital_usage_internal(db_session, tenant_id=tenant_id)
    return success_response(
        data,
        message="Hospital usage retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )
