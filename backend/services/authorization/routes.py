"""Public PAP, Platform Admin, and Internal PDP FastAPI routes for `authorization`."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from common.authorization import AuthorizationDecision
from common.exceptions import ForbiddenException, UnauthenticatedException
from common.logging import get_correlation_id
from common.security import RESOURCE_ASSERTION_HEADER, require_service_identity
from services.authorization.config import AuthorizationSettings
from services.authorization.database import (
    get_db_session,
    get_internal_db_session,
    get_platform_db_session,
    require_platform_operator,
)
from services.authorization.schemas import (
    AbacPolicyCreateRequest,
    AbacPolicyPublic,
    AbacPolicyUpdateRequest,
    AssignmentPublic,
    BatchEvaluateRequest,
    BatchEvaluateResponse,
    BootstrapOwnerProvisionRequest,
    BootstrapOwnerProvisionResponse,
    BreakGlassActivateRequest,
    BreakGlassPublic,
    BreakGlassReviewRequest,
    CustomPermissionCreateRequest,
    DecisionLogPublic,
    DlqReplayRequest,
    DlqReplayResponse,
    EvaluateRequest,
    InternalPermissionSyncRequest,
    InternalPermissionSyncResponse,
    InternalPlatformAssignmentRequest,
    InternalPlatformRevokeRequest,
    InternalPlatformRevokeResponse,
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
from services.authorization.service import AuthorizationService
from shared.context import ActorContext
from shared.schemas import ApiResponse, success_response

public_router = APIRouter(prefix="/authorization", tags=["Authorization Management"])
platform_router = APIRouter(prefix="/authorization/platform", tags=["Platform Authorization"])
internal_router = APIRouter(prefix="/internal/v1/authorization", tags=["Internal Authorization PDP"])


def _svc(request: Request) -> AuthorizationService:
    return request.app.state.authorization_service


def _meta(request: Request) -> dict[str, str | None]:
    settings: AuthorizationSettings = request.app.state.settings
    return {
        "correlation_id": get_correlation_id() or None,
        "service": settings.SERVICE_NAME,
        "version": settings.SERVICE_VERSION,
    }


async def _bind_gateway_user(
    request: Request,
    actor: ActorContext = Depends(require_service_identity),
) -> ActorContext:
    """Require cryptographically verified Gateway caller (`svc-gateway-*`) + signed user ActorContext."""
    if actor.service_name != "gateway":
        raise ForbiddenException(
            "Public authorization endpoints only accept requests forwarded by the verified API Gateway.",
            error_code="GATEWAY_CALLER_REQUIRED",
        )
    if actor.actor_type != "user" or actor.user_id is None or actor.session_id is None:
        raise UnauthenticatedException("Authenticated user session is required.")
    request.state.actor_context = actor
    return actor


async def _require_tenant_scoped(
    actor: ActorContext = Depends(_bind_gateway_user),
) -> ActorContext:
    """Require verified tenant context inside the signed internal ActorContext assertion."""
    if actor.tenant_id is None:
        raise ForbiddenException(
            "Verified tenant context is required.",
            error_code="TENANT_CONTEXT_REQUIRED",
        )
    return actor


# ---------------------------------------------------------------------------
# Public Tenant & Subject Authorization API (`/api/v1/authorization/*`)
# ---------------------------------------------------------------------------


@public_router.get("/my-permissions", response_model=ApiResponse[MyPermissionsResponse])
async def get_my_permissions(
    request: Request,
    actor: ActorContext = Depends(_bind_gateway_user),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[MyPermissionsResponse]:
    data = await svc.get_my_permissions(actor=actor)
    return success_response(data, **_meta(request))


@public_router.get("/permissions", response_model=ApiResponse[list[PermissionPublic]])
async def list_permissions(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[list[PermissionPublic]]:
    data = await svc.list_permissions(session, actor=actor)
    return success_response(data, **_meta(request))


@public_router.post(
    "/permissions/custom",
    response_model=ApiResponse[PermissionPublic],
    status_code=status.HTTP_201_CREATED,
)
async def create_custom_permission(
    request: Request,
    payload: CustomPermissionCreateRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[PermissionPublic]:
    data = await svc.create_custom_permission(session, actor=actor, payload=payload)
    return success_response(data, message="Custom permission created.", **_meta(request))


@public_router.get("/roles", response_model=ApiResponse[list[RolePublic]])
async def list_roles(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[list[RolePublic]]:
    data = await svc.list_roles(session, actor=actor)
    return success_response(data, **_meta(request))


@public_router.post("/roles", response_model=ApiResponse[RolePublic], status_code=status.HTTP_201_CREATED)
async def create_role(
    request: Request,
    payload: RoleCreateRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[RolePublic]:
    data = await svc.create_role(session, actor=actor, payload=payload)
    return success_response(data, message="Role created.", **_meta(request))


@public_router.patch("/roles/{role_id}", response_model=ApiResponse[RolePublic])
async def update_role(
    request: Request,
    role_id: UUID,
    payload: RoleUpdateRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[RolePublic]:
    data = await svc.update_role(session, actor=actor, role_id=role_id, payload=payload)
    return success_response(data, message="Role updated.", **_meta(request))


@public_router.delete("/roles/{role_id}", response_model=ApiResponse[dict[str, str]])
async def delete_role(
    request: Request,
    role_id: UUID,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[dict[str, str]]:
    data = await svc.delete_role(session, actor=actor, role_id=role_id)
    return success_response(data, message="Role archived.", **_meta(request))


@public_router.get("/assignments", response_model=ApiResponse[list[AssignmentPublic]])
async def list_assignments(
    request: Request,
    user_id: UUID | None = Query(default=None),
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[list[AssignmentPublic]]:
    data = await svc.list_assignments(session, actor=actor, user_id=user_id)
    return success_response(data, **_meta(request))


@public_router.post(
    "/assignments",
    response_model=ApiResponse[AssignmentPublic],
    status_code=status.HTTP_201_CREATED,
)
async def create_assignment(
    request: Request,
    payload: RoleAssignmentCreateRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[AssignmentPublic]:
    data = await svc.create_assignment(session, actor=actor, payload=payload)
    return success_response(data, message="Role assignment granted.", **_meta(request))


@public_router.patch("/assignments/{assignment_id}", response_model=ApiResponse[AssignmentPublic])
async def update_assignment(
    request: Request,
    assignment_id: UUID,
    payload: RoleAssignmentUpdateRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[AssignmentPublic]:
    data = await svc.update_assignment(session, actor=actor, assignment_id=assignment_id, payload=payload)
    return success_response(data, message="Role assignment updated.", **_meta(request))


@public_router.delete("/assignments/{assignment_id}", response_model=ApiResponse[AssignmentPublic])
async def revoke_assignment(
    request: Request,
    assignment_id: UUID,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[AssignmentPublic]:
    data = await svc.revoke_assignment(session, actor=actor, assignment_id=assignment_id)
    return success_response(data, message="Role assignment revoked.", **_meta(request))


@public_router.get("/policies", response_model=ApiResponse[list[AbacPolicyPublic]])
async def list_policies(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[list[AbacPolicyPublic]]:
    data = await svc.list_policies(session, actor=actor)
    return success_response(data, **_meta(request))


@public_router.post("/policies", response_model=ApiResponse[AbacPolicyPublic], status_code=status.HTTP_201_CREATED)
async def create_policy(
    request: Request,
    payload: AbacPolicyCreateRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[AbacPolicyPublic]:
    data = await svc.create_policy(session, actor=actor, payload=payload)
    return success_response(data, message="ABAC policy created.", **_meta(request))


@public_router.patch("/policies/{policy_id}", response_model=ApiResponse[AbacPolicyPublic])
async def update_policy(
    request: Request,
    policy_id: UUID,
    payload: AbacPolicyUpdateRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[AbacPolicyPublic]:
    data = await svc.update_policy(session, actor=actor, policy_id=policy_id, payload=payload)
    return success_response(data, message="ABAC policy updated.", **_meta(request))


@public_router.get("/sod-rules", response_model=ApiResponse[list[SoDRulePublic]])
async def list_sod_rules(
    request: Request,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[list[SoDRulePublic]]:
    data = await svc.list_sod_rules(session, actor=actor)
    return success_response(data, **_meta(request))


@public_router.post("/sod-rules", response_model=ApiResponse[SoDRulePublic], status_code=status.HTTP_201_CREATED)
async def create_sod_rule(
    request: Request,
    payload: SoDRuleCreateRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[SoDRulePublic]:
    data = await svc.create_sod_rule(session, actor=actor, payload=payload)
    return success_response(data, message="Separation of Duties rule created.", **_meta(request))


@public_router.delete("/sod-rules/{rule_id}", response_model=ApiResponse[dict[str, str]])
async def delete_sod_rule(
    request: Request,
    rule_id: UUID,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[dict[str, str]]:
    data = await svc.delete_sod_rule(session, actor=actor, rule_id=rule_id)
    return success_response(data, message="Separation of Duties rule deleted.", **_meta(request))


@public_router.post("/break-glass", response_model=ApiResponse[BreakGlassPublic], status_code=status.HTTP_201_CREATED)
async def activate_break_glass(
    request: Request,
    payload: BreakGlassActivateRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[BreakGlassPublic]:
    data = await svc.activate_break_glass(session, actor=actor, payload=payload)
    return success_response(data, message="Emergency break-glass override activated.", **_meta(request))


@public_router.post("/break-glass/{bg_id}/revoke", response_model=ApiResponse[BreakGlassPublic])
async def revoke_break_glass(
    request: Request,
    bg_id: UUID,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[BreakGlassPublic]:
    data = await svc.revoke_break_glass(session, actor=actor, bg_id=bg_id)
    return success_response(data, message="Break-glass session revoked.", **_meta(request))


@public_router.post("/break-glass/{bg_id}/review", response_model=ApiResponse[BreakGlassPublic])
async def review_break_glass(
    request: Request,
    bg_id: UUID,
    payload: BreakGlassReviewRequest,
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[BreakGlassPublic]:
    data = await svc.review_break_glass(session, actor=actor, bg_id=bg_id, payload=payload)
    return success_response(data, message="Break-glass session reviewed.", **_meta(request))


@public_router.get("/decision-logs", response_model=ApiResponse[list[DecisionLogPublic]])
async def list_decision_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    actor: ActorContext = Depends(_require_tenant_scoped),
    session: AsyncSession = Depends(get_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[list[DecisionLogPublic]]:
    data = await svc.list_decision_logs(session, actor=actor, limit=limit)
    return success_response(data, **_meta(request))


# ---------------------------------------------------------------------------
# Platform Operator Endpoints (`/api/v1/authorization/platform/*`, MFA + tenant=None)
# ---------------------------------------------------------------------------


@platform_router.get("/assignments", response_model=ApiResponse[list[AssignmentPublic]])
async def list_platform_assignments(
    request: Request,
    actor: ActorContext = Depends(require_platform_operator),
    session: AsyncSession = Depends(get_platform_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[list[AssignmentPublic]]:
    data = await svc.list_platform_assignments(session, actor=actor)
    return success_response(data, **_meta(request))


@platform_router.post(
    "/assignments",
    response_model=ApiResponse[AssignmentPublic],
    status_code=status.HTTP_201_CREATED,
)
async def grant_platform_assignment(
    request: Request,
    payload: RoleAssignmentCreateRequest,
    actor: ActorContext = Depends(require_platform_operator),
    session: AsyncSession = Depends(get_platform_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[AssignmentPublic]:
    data = await svc.grant_platform_assignment(session, actor=actor, payload=payload)
    return success_response(data, message="Platform assignment granted.", **_meta(request))


@platform_router.get("/tenants/{tenant_id}/rollout", response_model=ApiResponse[TenantRolloutPublic])
async def get_tenant_rollout(
    request: Request,
    tenant_id: UUID,
    actor: ActorContext = Depends(require_platform_operator),
    session: AsyncSession = Depends(get_platform_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[TenantRolloutPublic]:
    data = await svc.get_tenant_rollout(session, actor=actor, tenant_id=tenant_id)
    return success_response(data, **_meta(request))


@platform_router.patch("/tenants/{tenant_id}/rollout", response_model=ApiResponse[TenantRolloutPublic])
async def update_tenant_rollout(
    request: Request,
    tenant_id: UUID,
    payload: TenantRolloutUpdateRequest,
    actor: ActorContext = Depends(require_platform_operator),
    session: AsyncSession = Depends(get_platform_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[TenantRolloutPublic]:
    data = await svc.update_tenant_rollout(session, actor=actor, tenant_id=tenant_id, payload=payload)
    return success_response(data, message="Tenant rollout mode updated.", **_meta(request))


def _resolve_allowed_replay_queue(
    settings: AuthorizationSettings,
    payload: DlqReplayRequest | None,
) -> str:
    """Strictly validate DLQ replay targets against explicit allowlisted work queues before RabbitMQ calls."""
    target_queue = (
        payload.queue_name if payload and payload.queue_name is not None else settings.AUTHZ_CONSUMER_QUEUE_NAME
    ).strip()
    if (
        not target_queue
        or any(ch.isspace() for ch in target_queue)
        or any(tok in target_queue for tok in ("/", "\\", "..", "*", "#"))
        or target_queue.endswith((".dlq", ".quarantine"))
        or target_queue not in settings.allowed_replay_queues()
    ):
        raise ForbiddenException(
            "Queue replay is restricted to allowlisted authorization queues.",
            error_code="DLQ_QUEUE_FORBIDDEN",
        )
    return target_queue


@platform_router.post("/dlq/replay", response_model=ApiResponse[DlqReplayResponse])
async def platform_replay_dlq(
    request: Request,
    payload: DlqReplayRequest | None = None,
    actor: ActorContext = Depends(require_platform_operator),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[DlqReplayResponse]:
    settings: AuthorizationSettings = request.app.state.settings
    target_queue = _resolve_allowed_replay_queue(settings, payload)
    await svc.authorize_pap_action(actor=actor, permission_code="platform:rbac:manage", resource_type="platform")
    max_msgs = payload.max_messages if payload else 100
    allow_malformed = payload.approve_malformed if payload else False
    res = await request.app.state.rabbitmq_manager.replay_dlq(
        target_queue,
        max_messages=max_msgs,
        allow_malformed=allow_malformed,
    )
    return success_response(
        DlqReplayResponse(
            queue_name=target_queue,
            dlq_name=f"{target_queue}.dlq",
            replayed=res["replayed"],
            quarantined=res.get("quarantined", 0),
            failed=res["failed"],
        ),
        message="Dead-letter replay completed.",
        **_meta(request),
    )


# ---------------------------------------------------------------------------
# Internal PDP & Onboarding Endpoints (`/internal/v1/authorization/*`)
# ---------------------------------------------------------------------------


@internal_router.post("/evaluate", response_model=ApiResponse[AuthorizationDecision])
async def internal_evaluate(
    request: Request,
    payload: EvaluateRequest,
    caller: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
    resource_assertion: str | None = Header(default=None, alias=RESOURCE_ASSERTION_HEADER),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[AuthorizationDecision]:
    decision = await svc.evaluate_single(
        session,
        caller=caller,
        payload=payload,
        resource_assertion_token=resource_assertion,
    )
    await session.commit()
    return success_response(decision, **_meta(request))


@internal_router.post("/evaluate-batch", response_model=ApiResponse[BatchEvaluateResponse])
async def internal_evaluate_batch(
    request: Request,
    payload: BatchEvaluateRequest,
    caller: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
    resource_assertion: str | None = Header(default=None, alias=RESOURCE_ASSERTION_HEADER),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[BatchEvaluateResponse]:
    batch = await svc.evaluate_batch(
        session,
        caller=caller,
        payload=payload,
        resource_assertion_token=resource_assertion,
    )
    await session.commit()
    return success_response(batch, **_meta(request))


@internal_router.post("/permissions/sync", response_model=ApiResponse[InternalPermissionSyncResponse])
async def internal_sync_permissions(
    request: Request,
    payload: InternalPermissionSyncRequest,
    caller: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[InternalPermissionSyncResponse]:
    res = await svc.sync_permissions_internal(session, caller=caller, payload=payload)
    return success_response(res, message="Permissions synchronized.", **_meta(request))


@internal_router.post(
    "/bootstrap-owner",
    response_model=ApiResponse[BootstrapOwnerProvisionResponse],
)
async def internal_bootstrap_owner(
    request: Request,
    payload: BootstrapOwnerProvisionRequest,
    caller: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[BootstrapOwnerProvisionResponse]:
    if caller.service_name not in ("tenant", "platform", "authorization"):
        raise ForbiddenException(
            "Unauthorized caller for bootstrap-owner provisioning.",
            error_code="CALLER_SERVICE_UNTRUSTED",
        )
    res = await svc.bootstrap_owner_internal(session, payload=payload)
    return success_response(res, message="Hospital bootstrap owner provisioned.", **_meta(request))


@internal_router.post(
    "/platform/assignments",
    response_model=ApiResponse[AssignmentPublic],
)
async def internal_grant_platform_assignment(
    request: Request,
    payload: InternalPlatformAssignmentRequest,
    caller: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[AssignmentPublic]:
    if caller.service_name not in ("platform", "authorization"):
        raise ForbiddenException(
            "Unauthorized caller for platform role assignment.",
            error_code="CALLER_SERVICE_UNTRUSTED",
        )
    res = await svc.grant_platform_assignment_internal(
        session,
        user_id=payload.user_id,
        role_code=payload.role_code,
        actor_user_id=payload.actor_user_id or caller.user_id,
        reason=payload.reason,
    )
    return success_response(res, message="Platform role assigned.", **_meta(request))


@internal_router.delete(
    "/platform/assignments/{user_id}",
    response_model=ApiResponse[InternalPlatformRevokeResponse],
)
async def internal_revoke_platform_assignments(
    request: Request,
    user_id: UUID,
    payload: InternalPlatformRevokeRequest | None = None,
    caller: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
    svc: AuthorizationService = Depends(_svc),
) -> ApiResponse[InternalPlatformRevokeResponse]:
    if caller.service_name not in ("platform", "authorization"):
        raise ForbiddenException(
            "Unauthorized caller for platform role revocation.",
            error_code="CALLER_SERVICE_UNTRUSTED",
        )
    revoked = await svc.revoke_platform_assignments_internal(
        session,
        user_id=user_id,
        actor_user_id=(payload.actor_user_id if payload else None) or caller.user_id,
        reason=(payload.reason if payload else "Platform operator revoked"),
    )
    return success_response(
        InternalPlatformRevokeResponse(user_id=user_id, revoked_count=revoked),
        message="Platform assignments revoked.",
        **_meta(request),
    )


@internal_router.get("/tenants/{tenant_id}/rollout", response_model=ApiResponse[TenantRolloutPublic])
async def internal_get_tenant_rollout(
    request: Request,
    tenant_id: UUID,
    caller: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
) -> ApiResponse[TenantRolloutPublic]:
    from datetime import UTC, datetime
    from sqlalchemy import select
    from services.authorization.models import BootstrapStatus, RolloutEnforcementMode, TenantRolloutState

    if caller.service_name not in ("tenant", "gateway", "authorization", "platform"):
        raise ForbiddenException("Caller cannot query tenant rollout state.", error_code="CALLER_SERVICE_UNTRUSTED")
    row = (
        await session.execute(select(TenantRolloutState).where(TenantRolloutState.tenant_id == tenant_id))
    ).scalar_one_or_none()
    if row is None:
        return success_response(
            TenantRolloutPublic(
                tenant_id=tenant_id,
                bootstrap_status=BootstrapStatus.PENDING,
                enforcement_mode=RolloutEnforcementMode.BOOTSTRAP_ONLY,
                rollout_version=1,
                notes="Default safe rollout state before explicit provisioning.",
                updated_at=datetime.now(UTC),
            ),
            **_meta(request),
        )
    return success_response(
        TenantRolloutPublic(
            tenant_id=row.tenant_id,
            bootstrap_status=row.bootstrap_status,
            enforcement_mode=row.enforcement_mode,
            rollout_version=row.rollout_version,
            notes=row.notes,
            updated_at=row.updated_at,
        ),
        **_meta(request),
    )


@internal_router.post("/dlq/replay", response_model=ApiResponse[DlqReplayResponse])
async def internal_replay_dlq(
    request: Request,
    payload: DlqReplayRequest | None = None,
    caller: ActorContext = Depends(require_service_identity),
) -> ApiResponse[DlqReplayResponse]:
    if caller.service_name not in ("authorization", "platform"):
        raise ForbiddenException("Unauthorized caller for DLQ replay.", error_code="CALLER_SERVICE_UNTRUSTED")
    settings: AuthorizationSettings = request.app.state.settings
    target_queue = _resolve_allowed_replay_queue(settings, payload)
    max_msgs = payload.max_messages if payload else 100
    allow_malformed = payload.approve_malformed if payload else False
    res = await request.app.state.rabbitmq_manager.replay_dlq(
        target_queue,
        max_messages=max_msgs,
        allow_malformed=allow_malformed,
    )
    return success_response(
        DlqReplayResponse(
            queue_name=target_queue,
            dlq_name=f"{target_queue}.dlq",
            replayed=res["replayed"],
            quarantined=res.get("quarantined", 0),
            failed=res["failed"],
        ),
        message="Dead-letter replay completed.",
        **_meta(request),
    )
