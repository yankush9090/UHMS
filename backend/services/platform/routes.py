"""Public Platform Control-Plane (`/api/v1/platform/*`) and Internal (`/internal/v1/platform/*`) routes."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from common.authorization import AuthorizationClient, ResourceContext
from common.entitlements import EntitlementItem, TenantEntitlementBundle
from common.exceptions import ForbiddenException, ServiceUnavailableException
from common.logging import get_correlation_id
from common.security import require_service_identity
from services.platform.config import PlatformSettings
from services.platform.database import (
    get_db_session,
    get_internal_db_session,
    require_platform_operator,
)
from services.platform.schemas import (
    AnalyticsOverviewPublic,
    FeatureFlagCreateRequest,
    FeatureFlagPublic,
    FeatureFlagUpdateRequest,
    HospitalDirectoryPublic,
    HospitalLifecycleUpdateRequest,
    HospitalOnboardRequest,
    InternalUsageReportRequest,
    InvoiceCreateRequest,
    InvoiceCreditRequest,
    InvoicePaymentRequest,
    InvoicePublic,
    InvoiceRefundRequest,
    InvoiceVoidRequest,
    OnboardingAbortRequest,
    OnboardingWorkflowPublic,
    OperatorCreateRequest,
    OperatorPublic,
    OperatorStatusUpdateRequest,
    PlanCreateRequest,
    PlanPublic,
    PlanUpdateRequest,
    PlatformAuditLogPublic,
    PlatformDlqReplayRequest,
    PlatformDlqReplayResponse,
    QuotaOverrideRequest,
    SettingPublic,
    SettingUpsertRequest,
    SubscriptionChangePlanRequest,
    SubscriptionPublic,
    TenantEntitlementOverrideRequest,
    TrialExtendRequest,
    UsageCounterPublic,
)
from services.platform.service import PlatformService
from shared.context import ActorContext
from shared.schemas import ApiResponse, success_response

public_router = APIRouter(prefix="/platform", tags=["Platform Control Plane"])
internal_router = APIRouter(prefix="/internal/v1/platform", tags=["Internal Platform Control Plane"])


def _svc(request: Request) -> PlatformService:
    return request.app.state.platform_service


def _meta(request: Request) -> dict[str, str | None]:
    settings: PlatformSettings = request.app.state.settings
    return {
        "correlation_id": get_correlation_id() or None,
        "service": settings.SERVICE_NAME,
        "version": settings.SERVICE_VERSION,
    }


def _authorize_platform(
    permission_code: str,
    *,
    resource_type: str,
    fresh_mfa: bool = False,
) -> Any:
    """Enforce Gateway MFA, optional MFA freshness, AND Authorization PDP check before DB access."""

    async def _dependency(
        request: Request,
        actor: ActorContext = Depends(require_platform_operator),
    ) -> ActorContext:
        settings: PlatformSettings = request.app.state.settings
        if fresh_mfa:
            now_ts = int(datetime.now(UTC).timestamp())
            if (
                actor.mfa_verified_at is None
                or actor.mfa_verified_at > now_ts + 30
                or (now_ts - actor.mfa_verified_at) > settings.AUTH_MFA_FRESHNESS_SECONDS
            ):
                raise ForbiddenException(
                    "Fresh interactive MFA step-up verification is required for this sensitive operation.",
                    error_code="MFA_STEP_UP_REQUIRED",
                )

        authz_client: AuthorizationClient | None = getattr(request.app.state, "authorization_client", None)
        if authz_client is None:
            raise ServiceUnavailableException("Authorization PEP client is not configured.")

        target_tenant_id: UUID | None = None
        raw_tid = request.path_params.get("tenant_id")
        if raw_tid:
            try:
                target_tenant_id = UUID(str(raw_tid))
            except ValueError:
                target_tenant_id = None

        await authz_client.evaluate(
            actor=actor,
            action=permission_code,
            resource=ResourceContext(
                type=resource_type,
                id=str(target_tenant_id) if target_tenant_id else None,
                tenant_id=target_tenant_id,
            ),
        )
        return actor

    return Depends(_dependency)


def _resolve_allowed_replay_queue(
    settings: PlatformSettings,
    payload: PlatformDlqReplayRequest | None,
) -> str:
    target_queue = (
        payload.queue_name if payload and payload.queue_name is not None else settings.PLATFORM_CONSUMER_QUEUE_NAME
    ).strip()
    if (
        not target_queue
        or any(ch.isspace() for ch in target_queue)
        or any(tok in target_queue for tok in ("/", "\\", "..", "*", "#"))
        or target_queue.endswith((".dlq", ".quarantine"))
        or target_queue not in settings.allowed_replay_queues()
    ):
        raise ForbiddenException(
            "Queue replay is restricted to allowlisted platform queues.",
            error_code="DLQ_QUEUE_FORBIDDEN",
        )
    return target_queue


# ---------------------------------------------------------------------------
# FR-A: Platform Operator Management
# ---------------------------------------------------------------------------


@public_router.get("/operators", response_model=ApiResponse[list[OperatorPublic]])
async def list_operators(
    request: Request,
    status_filter: str | None = Query(default=None, alias="status"),
    _: ActorContext = _authorize_platform("platform:operator:read", resource_type="platform_operator"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[OperatorPublic]]:
    data = await svc.list_operators(session, status_filter=status_filter)
    return success_response(data, **_meta(request))


@public_router.post("/operators", response_model=ApiResponse[OperatorPublic], status_code=status.HTTP_201_CREATED)
async def provision_operator(
    request: Request,
    payload: OperatorCreateRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: ActorContext = _authorize_platform("platform:operator:manage", resource_type="platform_operator", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[OperatorPublic]:
    data = await svc.provision_operator(session, actor=actor, payload=payload, idempotency_key=idempotency_key)
    return success_response(data, message="Platform operator provisioned.", **_meta(request))


@public_router.patch("/operators/{operator_id}/status", response_model=ApiResponse[OperatorPublic])
async def update_operator_status(
    request: Request,
    operator_id: UUID,
    payload: OperatorStatusUpdateRequest,
    actor: ActorContext = _authorize_platform("platform:operator:manage", resource_type="platform_operator", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[OperatorPublic]:
    data = await svc.update_operator_status(session, actor=actor, operator_id=operator_id, payload=payload)
    return success_response(data, message="Platform operator status updated.", **_meta(request))


# ---------------------------------------------------------------------------
# FR-B: Global Platform Settings
# ---------------------------------------------------------------------------


@public_router.get("/settings", response_model=ApiResponse[list[SettingPublic]])
async def list_settings(
    request: Request,
    category: str | None = Query(default=None),
    _: ActorContext = _authorize_platform("platform:config:read", resource_type="platform_setting"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[SettingPublic]]:
    data = await svc.list_settings(session, category=category)
    return success_response(data, **_meta(request))


@public_router.put("/settings/{key}", response_model=ApiResponse[SettingPublic])
async def upsert_setting(
    request: Request,
    key: str,
    payload: SettingUpsertRequest,
    actor: ActorContext = _authorize_platform("platform:config:manage", resource_type="platform_setting", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[SettingPublic]:
    data = await svc.upsert_setting(session, actor=actor, key=key, payload=payload)
    return success_response(data, message="Platform setting updated.", **_meta(request))


# ---------------------------------------------------------------------------
# FR-C: Crash-Safe Hospital Onboarding Orchestration
# ---------------------------------------------------------------------------


@public_router.post(
    "/hospitals/onboard",
    response_model=ApiResponse[OnboardingWorkflowPublic],
    status_code=status.HTTP_201_CREATED,
)
async def onboard_hospital(
    request: Request,
    payload: HospitalOnboardRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: ActorContext = _authorize_platform("platform:hospital:provision", resource_type="onboarding_workflow", fresh_mfa=True),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[OnboardingWorkflowPublic]:
    data = await svc.start_or_replay_onboarding(actor=actor, payload=payload, idempotency_key=idempotency_key)
    return success_response(data, message="Hospital onboarding processed.", **_meta(request))


@public_router.get("/onboarding-workflows", response_model=ApiResponse[list[OnboardingWorkflowPublic]])
async def list_onboarding_workflows(
    request: Request,
    _: ActorContext = _authorize_platform("platform:hospital:read", resource_type="onboarding_workflow"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[OnboardingWorkflowPublic]]:
    data = await svc.list_onboarding_workflows(session)
    return success_response(data, **_meta(request))


@public_router.get("/onboarding-workflows/{workflow_id}", response_model=ApiResponse[OnboardingWorkflowPublic])
async def get_onboarding_workflow(
    request: Request,
    workflow_id: UUID,
    _: ActorContext = _authorize_platform("platform:hospital:read", resource_type="onboarding_workflow"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[OnboardingWorkflowPublic]:
    data = await svc.get_onboarding_workflow(session, workflow_id=workflow_id)
    return success_response(data, **_meta(request))


@public_router.post("/onboarding-workflows/{workflow_id}/resume", response_model=ApiResponse[OnboardingWorkflowPublic])
async def resume_onboarding(
    request: Request,
    workflow_id: UUID,
    actor: ActorContext = _authorize_platform("platform:hospital:provision", resource_type="onboarding_workflow", fresh_mfa=True),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[OnboardingWorkflowPublic]:
    data = await svc.resume_onboarding(actor=actor, workflow_id=workflow_id)
    return success_response(data, message="Onboarding workflow resumed.", **_meta(request))


@public_router.post("/onboarding-workflows/{workflow_id}/abort", response_model=ApiResponse[OnboardingWorkflowPublic])
async def abort_onboarding(
    request: Request,
    workflow_id: UUID,
    payload: OnboardingAbortRequest,
    actor: ActorContext = _authorize_platform("platform:hospital:provision", resource_type="onboarding_workflow", fresh_mfa=True),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[OnboardingWorkflowPublic]:
    data = await svc.abort_onboarding(actor=actor, workflow_id=workflow_id, reason=payload.reason)
    return success_response(data, message="Onboarding workflow aborted and compensated.", **_meta(request))


# ---------------------------------------------------------------------------
# FR-D: Hospital Directory, Lifecycle & Trial Governance
# ---------------------------------------------------------------------------


@public_router.get("/hospitals", response_model=ApiResponse[list[HospitalDirectoryPublic]])
async def list_hospitals(
    request: Request,
    status_filter: str | None = Query(default=None, alias="status"),
    tier: str | None = Query(default=None),
    _: ActorContext = _authorize_platform("platform:hospital:read", resource_type="platform_hospital"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[HospitalDirectoryPublic]]:
    data = await svc.list_hospitals(session, status_filter=status_filter, tier=tier)
    return success_response(data, **_meta(request))


@public_router.get("/hospitals/{tenant_id}", response_model=ApiResponse[HospitalDirectoryPublic])
async def get_hospital(
    request: Request,
    tenant_id: UUID,
    _: ActorContext = _authorize_platform("platform:hospital:read", resource_type="platform_hospital"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[HospitalDirectoryPublic]:
    data = await svc.get_hospital(session, tenant_id=tenant_id)
    return success_response(data, **_meta(request))


@public_router.patch("/hospitals/{tenant_id}/lifecycle", response_model=ApiResponse[HospitalDirectoryPublic])
async def update_hospital_lifecycle(
    request: Request,
    tenant_id: UUID,
    payload: HospitalLifecycleUpdateRequest,
    actor: ActorContext = _authorize_platform("platform:hospital:lifecycle", resource_type="platform_hospital", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[HospitalDirectoryPublic]:
    data = await svc.update_hospital_lifecycle(session, actor=actor, tenant_id=tenant_id, payload=payload)
    return success_response(data, message="Hospital lifecycle updated.", **_meta(request))


@public_router.post("/hospitals/{tenant_id}/trial/extend", response_model=ApiResponse[SubscriptionPublic])
async def extend_trial(
    request: Request,
    tenant_id: UUID,
    payload: TrialExtendRequest,
    actor: ActorContext = _authorize_platform("platform:hospital:lifecycle", resource_type="platform_hospital", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[SubscriptionPublic]:
    data = await svc.extend_hospital_trial(session, actor=actor, tenant_id=tenant_id, payload=payload)
    return success_response(data, message="Hospital trial extended.", **_meta(request))


# ---------------------------------------------------------------------------
# FR-E: Plans, Subscriptions, Invoices & Immutable Financial Ledger
# ---------------------------------------------------------------------------


@public_router.get("/plans", response_model=ApiResponse[list[PlanPublic]])
async def list_plans(
    request: Request,
    _: ActorContext = _authorize_platform("platform:subscription:read", resource_type="subscription_plan"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[PlanPublic]]:
    data = await svc.list_plans(session)
    return success_response(data, **_meta(request))


@public_router.post("/plans", response_model=ApiResponse[PlanPublic], status_code=status.HTTP_201_CREATED)
async def create_plan(
    request: Request,
    payload: PlanCreateRequest,
    actor: ActorContext = _authorize_platform("platform:subscription:manage", resource_type="subscription_plan", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[PlanPublic]:
    data = await svc.create_plan(session, actor=actor, payload=payload)
    return success_response(data, message="Subscription plan created.", **_meta(request))


@public_router.patch("/plans/{plan_id}", response_model=ApiResponse[PlanPublic])
async def update_plan(
    request: Request,
    plan_id: UUID,
    payload: PlanUpdateRequest,
    actor: ActorContext = _authorize_platform("platform:subscription:manage", resource_type="subscription_plan", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[PlanPublic]:
    data = await svc.update_plan(session, actor=actor, plan_id=plan_id, payload=payload)
    return success_response(data, message="Subscription plan updated.", **_meta(request))


@public_router.get("/hospitals/{tenant_id}/subscription", response_model=ApiResponse[SubscriptionPublic])
async def get_hospital_subscription(
    request: Request,
    tenant_id: UUID,
    _: ActorContext = _authorize_platform("platform:subscription:read", resource_type="hospital_subscription"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[SubscriptionPublic]:
    data = await svc.get_hospital_subscription(session, tenant_id=tenant_id)
    return success_response(data, **_meta(request))


@public_router.post("/hospitals/{tenant_id}/subscription/change-plan", response_model=ApiResponse[SubscriptionPublic])
async def change_hospital_plan(
    request: Request,
    tenant_id: UUID,
    payload: SubscriptionChangePlanRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: ActorContext = _authorize_platform("platform:subscription:manage", resource_type="hospital_subscription", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[SubscriptionPublic]:
    data = await svc.change_hospital_plan(
        session, actor=actor, tenant_id=tenant_id, payload=payload, idempotency_key=idempotency_key
    )
    return success_response(data, message="Hospital subscription plan updated.", **_meta(request))


@public_router.get("/hospitals/{tenant_id}/invoices", response_model=ApiResponse[list[InvoicePublic]])
async def list_hospital_invoices(
    request: Request,
    tenant_id: UUID,
    _: ActorContext = _authorize_platform("platform:subscription:read", resource_type="subscription_invoice"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[InvoicePublic]]:
    data = await svc.list_hospital_invoices(session, tenant_id=tenant_id)
    return success_response(data, **_meta(request))


@public_router.post("/hospitals/{tenant_id}/invoices", response_model=ApiResponse[InvoicePublic], status_code=status.HTTP_201_CREATED)
async def create_invoice(
    request: Request,
    tenant_id: UUID,
    payload: InvoiceCreateRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: ActorContext = _authorize_platform("platform:subscription:manage", resource_type="subscription_invoice", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[InvoicePublic]:
    data = await svc.create_invoice(session, actor=actor, tenant_id=tenant_id, payload=payload, idempotency_key=idempotency_key)
    return success_response(data, message="Subscription invoice issued.", **_meta(request))


@public_router.post("/invoices/{invoice_id}/payments", response_model=ApiResponse[InvoicePublic])
async def record_invoice_payment(
    request: Request,
    invoice_id: UUID,
    payload: InvoicePaymentRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: ActorContext = _authorize_platform("platform:subscription:manage", resource_type="subscription_ledger_entry", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[InvoicePublic]:
    data = await svc.record_invoice_payment(session, actor=actor, invoice_id=invoice_id, payload=payload, idempotency_key=idempotency_key)
    return success_response(data, message="Administrative payment settlement recorded.", **_meta(request))


@public_router.post("/invoices/{invoice_id}/credits", response_model=ApiResponse[InvoicePublic])
async def apply_invoice_credit(
    request: Request,
    invoice_id: UUID,
    payload: InvoiceCreditRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: ActorContext = _authorize_platform("platform:subscription:manage", resource_type="subscription_ledger_entry", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[InvoicePublic]:
    data = await svc.apply_invoice_credit(session, actor=actor, invoice_id=invoice_id, payload=payload, idempotency_key=idempotency_key)
    return success_response(data, message="Invoice credit applied.", **_meta(request))


@public_router.post("/invoices/{invoice_id}/refunds", response_model=ApiResponse[InvoicePublic])
async def record_invoice_refund(
    request: Request,
    invoice_id: UUID,
    payload: InvoiceRefundRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: ActorContext = _authorize_platform("platform:subscription:manage", resource_type="subscription_ledger_entry", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[InvoicePublic]:
    data = await svc.record_invoice_refund(session, actor=actor, invoice_id=invoice_id, payload=payload, idempotency_key=idempotency_key)
    return success_response(data, message="Administrative refund recorded.", **_meta(request))


@public_router.post("/invoices/{invoice_id}/void", response_model=ApiResponse[InvoicePublic])
async def void_invoice(
    request: Request,
    invoice_id: UUID,
    payload: InvoiceVoidRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: ActorContext = _authorize_platform("platform:subscription:manage", resource_type="subscription_invoice", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[InvoicePublic]:
    data = await svc.void_invoice(session, actor=actor, invoice_id=invoice_id, payload=payload, idempotency_key=idempotency_key)
    return success_response(data, message="Invoice voided.", **_meta(request))


# ---------------------------------------------------------------------------
# FR-F, FR-G, FR-H, FR-I: Flags, Quotas, Analytics, Audit & DLQ
# ---------------------------------------------------------------------------


@public_router.get("/feature-flags", response_model=ApiResponse[list[FeatureFlagPublic]])
async def list_feature_flags(
    request: Request,
    _: ActorContext = _authorize_platform("platform:entitlement:read", resource_type="feature_flag"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[FeatureFlagPublic]]:
    data = await svc.list_feature_flags(session)
    return success_response(data, **_meta(request))


@public_router.post("/feature-flags", response_model=ApiResponse[FeatureFlagPublic], status_code=status.HTTP_201_CREATED)
async def create_feature_flag(
    request: Request,
    payload: FeatureFlagCreateRequest,
    actor: ActorContext = _authorize_platform("platform:entitlement:manage", resource_type="feature_flag", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[FeatureFlagPublic]:
    data = await svc.create_feature_flag(session, actor=actor, payload=payload)
    return success_response(data, message="Feature flag created.", **_meta(request))


@public_router.patch("/feature-flags/{flag_key}", response_model=ApiResponse[FeatureFlagPublic])
async def update_feature_flag(
    request: Request,
    flag_key: str,
    payload: FeatureFlagUpdateRequest,
    actor: ActorContext = _authorize_platform("platform:entitlement:manage", resource_type="feature_flag", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[FeatureFlagPublic]:
    data = await svc.update_feature_flag(session, actor=actor, flag_key=flag_key, payload=payload)
    return success_response(data, message="Feature flag updated.", **_meta(request))


@public_router.put("/hospitals/{tenant_id}/entitlements/{flag_key}", response_model=ApiResponse[EntitlementItem])
async def override_tenant_entitlement(
    request: Request,
    tenant_id: UUID,
    flag_key: str,
    payload: TenantEntitlementOverrideRequest,
    actor: ActorContext = _authorize_platform("platform:entitlement:manage", resource_type="tenant_feature_override", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[EntitlementItem]:
    data = await svc.set_tenant_feature_override(session, actor=actor, tenant_id=tenant_id, flag_key=flag_key, payload=payload)
    return success_response(data, message="Tenant feature override saved.", **_meta(request))


@public_router.get("/hospitals/{tenant_id}/usage", response_model=ApiResponse[list[UsageCounterPublic]])
async def get_hospital_usage(
    request: Request,
    tenant_id: UUID,
    _: ActorContext = _authorize_platform("platform:quota:read", resource_type="tenant_usage_counter"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[UsageCounterPublic]]:
    data = await svc.get_hospital_usage(session, tenant_id=tenant_id)
    return success_response(data, **_meta(request))


@public_router.patch("/hospitals/{tenant_id}/quotas", response_model=ApiResponse[HospitalDirectoryPublic])
async def override_hospital_quotas(
    request: Request,
    tenant_id: UUID,
    payload: QuotaOverrideRequest,
    actor: ActorContext = _authorize_platform("platform:quota:manage", resource_type="tenant_usage_counter", fresh_mfa=True),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[HospitalDirectoryPublic]:
    data = await svc.override_hospital_quotas(session, actor=actor, tenant_id=tenant_id, payload=payload)
    return success_response(data, message="Hospital quotas updated.", **_meta(request))


@public_router.post("/hospitals/{tenant_id}/usage/reconcile", response_model=ApiResponse[list[UsageCounterPublic]])
async def reconcile_hospital_usage(
    request: Request,
    tenant_id: UUID,
    actor: ActorContext = _authorize_platform("platform:quota:manage", resource_type="tenant_usage_counter"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[UsageCounterPublic]]:
    data = await svc.reconcile_hospital_usage(session, actor=actor, tenant_id=tenant_id)
    return success_response(data, message="Hospital usage reconciled.", **_meta(request))


@public_router.get("/analytics/overview", response_model=ApiResponse[AnalyticsOverviewPublic])
async def get_analytics_overview(
    request: Request,
    _: ActorContext = _authorize_platform("platform:analytics:read", resource_type="platform_hospital"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[AnalyticsOverviewPublic]:
    data = await svc.get_analytics_overview(session)
    return success_response(data, **_meta(request))


@public_router.get("/audit-logs", response_model=ApiResponse[list[PlatformAuditLogPublic]])
async def list_audit_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    target_tenant_id: UUID | None = Query(default=None),
    _: ActorContext = _authorize_platform("platform:audit:read", resource_type="platform_audit_log"),
    session: AsyncSession = Depends(get_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[list[PlatformAuditLogPublic]]:
    data = await svc.list_audit_logs(session, limit=limit, target_tenant_id=target_tenant_id)
    return success_response(data, **_meta(request))


@public_router.post("/dlq/replay", response_model=ApiResponse[PlatformDlqReplayResponse])
async def replay_dlq(
    request: Request,
    payload: PlatformDlqReplayRequest | None = None,
    _: ActorContext = _authorize_platform("platform:config:manage", resource_type="platform_setting", fresh_mfa=True),
) -> ApiResponse[PlatformDlqReplayResponse]:
    settings: PlatformSettings = request.app.state.settings
    target_queue = _resolve_allowed_replay_queue(settings, payload)
    max_msgs = payload.max_messages if payload else 100
    allow_malformed = payload.approve_malformed if payload else False
    res = await request.app.state.rabbitmq_manager.replay_dlq(
        target_queue,
        max_messages=max_msgs,
        allow_malformed=allow_malformed,
    )
    return success_response(
        PlatformDlqReplayResponse(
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
# Internal Service-Only Endpoints (`/internal/v1/platform/*`, Blocked at Gateway)
# ---------------------------------------------------------------------------


@internal_router.get(
    "/tenants/{tenant_id}/entitlements",
    response_model=ApiResponse[TenantEntitlementBundle],
)
async def internal_get_tenant_entitlements(
    request: Request,
    tenant_id: UUID,
    _: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[TenantEntitlementBundle]:
    data = await svc.evaluate_tenant_entitlements_internal(session, tenant_id=tenant_id)
    return success_response(data, **_meta(request))


@internal_router.get("/settings/{key}", response_model=ApiResponse[SettingPublic])
async def internal_get_setting(
    request: Request,
    key: str,
    _: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[SettingPublic]:
    data = await svc.get_setting_internal(session, key=key)
    return success_response(data, **_meta(request))


@internal_router.post("/usage/report", response_model=ApiResponse[UsageCounterPublic])
async def internal_report_usage(
    request: Request,
    payload: InternalUsageReportRequest,
    _: ActorContext = Depends(require_service_identity),
    session: AsyncSession = Depends(get_internal_db_session),
    svc: PlatformService = Depends(_svc),
) -> ApiResponse[UsageCounterPublic]:
    data = await svc.report_usage_internal(session, payload=payload)
    return success_response(data, **_meta(request))


@internal_router.post("/dlq/replay", response_model=ApiResponse[PlatformDlqReplayResponse])
async def internal_replay_dlq(
    request: Request,
    payload: PlatformDlqReplayRequest | None = None,
    caller: ActorContext = Depends(require_service_identity),
) -> ApiResponse[PlatformDlqReplayResponse]:
    if caller.service_name not in ("platform", "authorization"):
        raise ForbiddenException("Unauthorized caller for DLQ replay.", error_code="CALLER_SERVICE_UNTRUSTED")
    settings: PlatformSettings = request.app.state.settings
    target_queue = _resolve_allowed_replay_queue(settings, payload)
    max_msgs = payload.max_messages if payload else 100
    allow_malformed = payload.approve_malformed if payload else False
    res = await request.app.state.rabbitmq_manager.replay_dlq(
        target_queue,
        max_messages=max_msgs,
        allow_malformed=allow_malformed,
    )
    return success_response(
        PlatformDlqReplayResponse(
            queue_name=target_queue,
            dlq_name=f"{target_queue}.dlq",
            replayed=res["replayed"],
            quarantined=res.get("quarantined", 0),
            failed=res["failed"],
        ),
        message="Dead-letter replay completed.",
        **_meta(request),
    )
