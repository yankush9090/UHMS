"""Domain service logic for UHMS Platform Management (`platform`)."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
from typing import Any
from uuid import UUID, uuid4

import httpx
from redis.exceptions import RedisError
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from common.database import DatabaseManager
from common.entitlements import (
    EntitlementItem,
    TenantEntitlementBundle,
    entitlement_bundle_key,
    entitlement_version_key,
    killswitch_key,
)
from common.exceptions import (
    ConflictException,
    ForbiddenException,
    NotFoundException,
    ServiceUnavailableException,
    ValidationException,
)
from common.logging import CORRELATION_ID_HEADER, get_correlation_id, get_logger, redact_sensitive_data
from common.outbox import build_outbox_record
from common.rabbitmq import DlqReplayClaim
from common.redis import RedisManager
from common.security import SERVICE_TOKEN_HEADER, load_ed25519_private_key, mint_service_token
from services.platform.config import PlatformSettings
from services.platform.models import (
    FeatureFlag,
    HospitalDirectory,
    HospitalSubscription,
    OnboardingWorkflow,
    PlanEntitlement,
    PlatformAuditLog,
    PlatformDlqReplayState,
    PlatformOperator,
    PlatformOutboxEvent,
    PlatformProcessedEvent,
    PlatformSetting,
    PlatformSettingHistory,
    SubscriptionInvoice,
    SubscriptionLedgerEntry,
    SubscriptionPlan,
    TenantFeatureOverride,
    TenantUsageCounter,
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
    LedgerEntryPublic,
    OnboardingWorkflowPublic,
    OperatorCreateRequest,
    OperatorPublic,
    OperatorStatusUpdateRequest,
    PlanCreateRequest,
    PlanEntitlementInput,
    PlanPublic,
    PlanUpdateRequest,
    PlatformAuditLogPublic,
    QuotaOverrideRequest,
    SettingPublic,
    SettingUpsertRequest,
    SubscriptionChangePlanRequest,
    SubscriptionPublic,
    TenantEntitlementOverrideRequest,
    TrialExtendRequest,
    UsageCounterPublic,
)
from shared.context import ActorContext
from shared.events import MAX_DLQ_REPLAY_COUNT, EventEnvelope

logger = get_logger("uhms.platform.service")

_SECRET_KEY_RE = re.compile(r"(secret|password|passwd|private_key|signing_key|encryption_key|api_key|dsn|token)", re.I)
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_SETTING_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,127}$")
_LIFECYCLE_TRANSITIONS: dict[str, set[str]] = {
    "provisioning": {"active", "suspended", "archived"},
    "active": {"suspended", "archived"},
    "suspended": {"active", "archived"},
    "archived": set(),
}
_OPERATOR_ROLE_MAP: dict[str, str] = {
    "super_admin": "platform_super_admin",
    "platform_ops": "platform_ops",
    "billing_admin": "platform_billing_admin",
    "support_readonly": "platform_support_readonly",
}


def _sha256_canonical(data: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _round_minor_proration(delta_minor: int, remaining_seconds: int, total_seconds: int) -> int:
    if delta_minor <= 0 or remaining_seconds <= 0 or total_seconds <= 0:
        return 0
    raw = (Decimal(delta_minor) * Decimal(remaining_seconds)) / Decimal(total_seconds)
    val = int(raw.quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    return max(0, min(delta_minor, val))


def _contains_secret_pattern(key: str, value: Any) -> bool:
    if _SECRET_KEY_RE.search(key):
        return True
    serialized = json.dumps(value, default=str) if not isinstance(value, str) else value
    if _PEM_RE.search(serialized):
        return True
    if isinstance(value, dict):
        for k, v in value.items():
            if _contains_secret_pattern(str(k), v):
                return True
    return False


def _setting_cache_key(key: str) -> str:
    return f"plat:settings:{key}"


class PlatformDlqReplayTracker:
    """Crash-safe PostgreSQL tracker capping DLQ replay budget across replicas."""

    def __init__(self, internal_db_manager: DatabaseManager) -> None:
        self._internal_db_manager = internal_db_manager

    async def claim_replay_slot(
        self,
        *,
        queue_name: str,
        message_key: str,
        observed_count: int,
        max_replay_count: int,
    ) -> DlqReplayClaim:
        now = datetime.now(UTC)
        async with self._internal_db_manager.session(internal_service=True) as session:
            stmt = (
                pg_insert(PlatformDlqReplayState)
                .values(queue_name=queue_name, message_key=message_key, replay_count=0, updated_at=now)
                .on_conflict_do_nothing(index_elements=["queue_name", "message_key"])
            )
            await session.execute(stmt)
            row = (
                await session.execute(
                    select(PlatformDlqReplayState)
                    .where(
                        PlatformDlqReplayState.queue_name == queue_name,
                        PlatformDlqReplayState.message_key == message_key,
                    )
                    .with_for_update()
                )
            ).scalar_one()
            eff = max(int(row.replay_count), int(observed_count))
            if row.quarantined_at is not None or eff >= max_replay_count:
                if row.quarantined_at is None:
                    row.quarantined_at = now
                    row.quarantine_reason = "replay_limit_exceeded"
                row.replay_count = eff
                row.updated_at = now
                await session.flush()
                return DlqReplayClaim(allowed=False, next_replay_count=eff, reason="replay_limit_exceeded")

            nxt = eff + 1
            row.replay_count = nxt
            row.last_replayed_at = now
            row.updated_at = now
            await session.flush()
            return DlqReplayClaim(allowed=True, next_replay_count=nxt)

    async def mark_quarantined(
        self,
        *,
        queue_name: str,
        message_key: str,
        reason: str,
        min_replay_count: int,
    ) -> None:
        now = datetime.now(UTC)
        async with self._internal_db_manager.session(internal_service=True) as session:
            stmt = (
                pg_insert(PlatformDlqReplayState)
                .values(
                    queue_name=queue_name,
                    message_key=message_key,
                    replay_count=max(0, min_replay_count),
                    quarantined_at=now,
                    quarantine_reason=reason[:128],
                    updated_at=now,
                )
                .on_conflict_do_nothing(index_elements=["queue_name", "message_key"])
            )
            await session.execute(stmt)
            row = (
                await session.execute(
                    select(PlatformDlqReplayState)
                    .where(
                        PlatformDlqReplayState.queue_name == queue_name,
                        PlatformDlqReplayState.message_key == message_key,
                    )
                    .with_for_update()
                )
            ).scalar_one()
            row.replay_count = max(int(row.replay_count), max(0, min_replay_count))
            if row.quarantined_at is None:
                row.quarantined_at = now
            row.quarantine_reason = reason[:128]
            row.updated_at = now
            await session.flush()


class PlatformService:
    """Orchestrates UHMS platform control-plane capabilities safely and fail-closed."""

    def __init__(
        self,
        settings: PlatformSettings,
        *,
        internal_db_manager: DatabaseManager,
        redis_manager: RedisManager | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings
        self.internal_db_manager = internal_db_manager
        self._redis = redis_manager
        self._http_client = http_client
        assert settings.SERVICE_PRIVATE_KEY_PEM is not None
        self._private_key = load_ed25519_private_key(settings.SERVICE_PRIVATE_KEY_PEM)

    def _require_redis(self) -> Any:
        if self._redis is None or not self._redis.enabled:
            raise ServiceUnavailableException(
                "Platform Redis security/cache store is unavailable.",
                error_code="AUTH_DEPENDENCY_UNAVAILABLE",
            )
        client = self._redis.get_client()
        if client is None:
            raise ServiceUnavailableException(
                "Platform Redis security/cache store is unavailable.",
                error_code="AUTH_DEPENDENCY_UNAVAILABLE",
            )
        return client

    async def _call_internal_service(
        self,
        method: str,
        *,
        target_service: str,
        base_url: str,
        path: str,
        json_body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        svc_tok = mint_service_token(
            caller_service="platform",
            target_service=target_service,
            private_key=self._private_key,
            kid=self._settings.SERVICE_KEY_ID,
            issuer=self._settings.SERVICE_TOKEN_ISSUER,
        )
        headers: dict[str, str] = {SERVICE_TOKEN_HEADER: f"Bearer {svc_tok}"}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        corr = correlation_id or get_correlation_id()
        if corr:
            headers[CORRELATION_ID_HEADER] = corr

        client = self._http_client
        owns = client is None
        if client is None:
            client = httpx.AsyncClient(timeout=httpx.Timeout(5.0))
        try:
            resp = await client.request(
                method,
                f"{base_url.rstrip('/')}{path}",
                headers=headers,
                json=json_body,
                params=params,
            )
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            raise ServiceUnavailableException(
                f"Downstream '{target_service}' service unavailable.",
                error_code="UPSTREAM_SERVICE_UNAVAILABLE",
            ) from exc
        finally:
            if owns:
                await client.aclose()

        try:
            payload = resp.json()
        except ValueError:
            payload = {}

        if 200 <= resp.status_code < 300:
            return dict(payload.get("data", payload))

        err = payload.get("error", {}) if isinstance(payload, dict) else {}
        err_code = str(err.get("code") or "UPSTREAM_ERROR")
        err_msg = str(err.get("message") or f"Upstream '{target_service}' call failed.")
        if resp.status_code == 409:
            raise ConflictException(err_msg, error_code=err_code)
        if resp.status_code == 404:
            raise NotFoundException(err_msg, error_code=err_code)
        if resp.status_code == 403:
            raise ForbiddenException(err_msg, error_code=err_code)
        if resp.status_code == 422:
            raise ValidationException(err_msg, error_code=err_code)
        raise ServiceUnavailableException(err_msg, error_code=err_code)

    async def _write_audit(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext | None,
        action: str,
        resource_type: str,
        resource_id: str | None = None,
        target_tenant_id: UUID | None = None,
        before_state: dict[str, Any] | None = None,
        after_state: dict[str, Any] | None = None,
        outcome: str = "success",
    ) -> None:
        """Write immutable audit log inside active transaction; fail closed on DB write failure."""
        log_row = PlatformAuditLog(
            correlation_id=(actor.correlation_id if actor else None) or get_correlation_id() or None,
            actor_user_id=actor.user_id if actor else None,
            actor_session_id=actor.session_id if actor else None,
            actor_service=(actor.service_name if actor and actor.service_name else "platform"),
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            target_tenant_id=target_tenant_id,
            outcome=outcome,
            before_state=redact_sensitive_data(before_state) if before_state is not None else None,
            after_state=redact_sensitive_data(after_state) if after_state is not None else None,
        )
        session.add(log_row)
        try:
            await session.flush()
        except SQLAlchemyError as exc:
            logger.error("Audit persistence failed; rolling back platform transaction", extra={"action": action})
            raise ServiceUnavailableException(
                "Audit logging failed; mutation aborted safely.",
                error_code="AUDIT_PERSISTENCE_FAILED",
            ) from exc

    async def _bump_entitlement_cache_fence(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
    ) -> int:
        """Increment authoritative entitlement_version in DB and invalidate versioned Redis gate."""
        redis = self._require_redis()
        directory = await session.scalar(
            select(HospitalDirectory).where(HospitalDirectory.tenant_id == tenant_id).with_for_update()
        )
        new_ver = 1
        if directory is not None:
            directory.entitlement_version += 1
            new_ver = int(directory.entitlement_version)
            await session.flush()
        try:
            await redis.set(
                entitlement_version_key(tenant_id),
                f"v:{new_ver}",
                ex=self._settings.PLATFORM_ENTITLEMENT_CACHE_TTL_SECONDS,
            )
        except (RedisError, OSError, TimeoutError) as exc:
            raise ServiceUnavailableException(
                "Entitlement cache invalidation failed; transaction aborted.",
                error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE",
            ) from exc
        return new_ver

    # ------------------------------------------------------------------
    # FR-A: Platform Operators
    # ------------------------------------------------------------------

    async def list_operators(self, session: AsyncSession, *, status_filter: str | None = None) -> list[OperatorPublic]:
        stmt = select(PlatformOperator).where(PlatformOperator.deleted_at.is_(None))
        if status_filter:
            stmt = stmt.where(PlatformOperator.status == status_filter)
        rows = list((await session.scalars(stmt.order_by(PlatformOperator.created_at.desc()))).all())
        return [self._to_operator_public(r) for r in rows]

    async def provision_operator(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        payload: OperatorCreateRequest,
        idempotency_key: str | None,
    ) -> OperatorPublic:
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationException("Idempotency-Key header is required.", error_code="IDEMPOTENCY_KEY_REQUIRED")
        cleaned_key = idempotency_key.strip()[:128]
        req_hash = _sha256_canonical(payload.model_dump(exclude={"password"}))

        existing_idem = await session.scalar(
            select(PlatformOperator).where(PlatformOperator.idempotency_key == cleaned_key)
        )
        if existing_idem is not None:
            if existing_idem.request_hash != req_hash:
                raise ConflictException("Idempotency-Key reused with different payload.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            return self._to_operator_public(existing_idem)

        # Resolve or create identity in Auth (no credential storage in `platform`).
        try:
            auth_user = await self._call_internal_service(
                "GET",
                target_service="auth",
                base_url=self._settings.AUTH_SERVICE_URL,
                path="/internal/v1/auth/users/lookup",
                params={"email": payload.email},
                correlation_id=actor.correlation_id,
            )
            auth_user_id = UUID(str(auth_user["id"]))
        except NotFoundException:
            auth_user = await self._call_internal_service(
                "POST",
                target_service="auth",
                base_url=self._settings.AUTH_SERVICE_URL,
                path="/internal/v1/auth/users",
                json_body={
                    "email": payload.email,
                    "password": payload.password,
                    "require_verification": payload.password is None,
                    "must_change_password": payload.password is None,
                },
                idempotency_key=f"plat-op:{cleaned_key}",
                correlation_id=actor.correlation_id,
            )
            auth_user_id = UUID(str(auth_user["id"]))

        if actor.user_id and auth_user_id == actor.user_id:
            raise ForbiddenException("Operators cannot provision or elevate themselves.", error_code="SELF_MODIFICATION_FORBIDDEN")

        duplicate = await session.scalar(
            select(PlatformOperator).where(
                PlatformOperator.auth_user_id == auth_user_id,
                PlatformOperator.deleted_at.is_(None),
            )
        )
        if duplicate is not None:
            raise ConflictException("User is already registered as a platform operator.", error_code="OPERATOR_ALREADY_EXISTS")

        op_row = PlatformOperator(
            auth_user_id=auth_user_id,
            work_email_snapshot=payload.email,
            display_name=payload.display_name.strip(),
            operator_category=payload.operator_category,
            status="active",
            mfa_required=True,
            notes=payload.notes,
            invited_by=actor.user_id,
            idempotency_key=cleaned_key,
            request_hash=req_hash,
        )
        session.add(op_row)
        await session.flush()

        role_code = _OPERATOR_ROLE_MAP[payload.operator_category]
        await self._call_internal_service(
            "POST",
            target_service="authorization",
            base_url=self._settings.AUTHORIZATION_SERVICE_URL,
            path="/internal/v1/authorization/platform/assignments",
            json_body={
                "user_id": str(auth_user_id),
                "role_code": role_code,
                "actor_user_id": str(actor.user_id) if actor.user_id else None,
                "reason": f"Platform operator provisioned ({payload.operator_category})",
            },
            correlation_id=actor.correlation_id,
        )

        await self._write_audit(
            session,
            actor=actor,
            action="platform.operator.provisioned",
            resource_type="platform_operator",
            resource_id=str(op_row.id),
            after_state={"auth_user_id": str(auth_user_id), "operator_category": op_row.operator_category, "role_code": role_code},
        )
        session.add(
            build_outbox_record(
                PlatformOutboxEvent,
                event_name="platform.operator.provisioned.v1",
                correlation_id=actor.correlation_id,
                payload={
                    "operator_id": str(op_row.id),
                    "auth_user_id": str(auth_user_id),
                    "operator_category": op_row.operator_category,
                    "role_code": role_code,
                },
            )
        )
        await session.flush()
        await session.refresh(op_row)
        return self._to_operator_public(op_row)

    async def update_operator_status(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        operator_id: UUID,
        payload: OperatorStatusUpdateRequest,
    ) -> OperatorPublic:
        # Serialize concurrent super-admin status transitions to prevent simultaneous removal
        # of the last two active super admins from both passing under READ COMMITTED.
        await session.execute(text("SELECT pg_advisory_xact_lock(hashtext('uhms_platform_super_admin_guard'))"))
        target = await session.scalar(
            select(PlatformOperator)
            .where(PlatformOperator.id == operator_id, PlatformOperator.deleted_at.is_(None))
            .with_for_update()
        )
        if target is None:
            raise NotFoundException("Platform operator not found.")
        if actor.user_id and target.auth_user_id == actor.user_id:
            raise ForbiddenException("Operators cannot suspend or modify themselves.", error_code="SELF_MODIFICATION_FORBIDDEN")

        prev_status = target.status
        if payload.status in ("suspended", "deactivated") and target.operator_category == "super_admin" and prev_status == "active":
            other_supers = int(
                (
                    await session.scalar(
                        select(func.count(PlatformOperator.id)).where(
                            PlatformOperator.operator_category == "super_admin",
                            PlatformOperator.status == "active",
                            PlatformOperator.deleted_at.is_(None),
                            PlatformOperator.id != target.id,
                        )
                    )
                )
                or 0
            )
            if other_supers < 1:
                raise ConflictException(
                    "Cannot suspend or deactivate the last active platform super admin.",
                    error_code="LAST_SUPER_ADMIN_PROTECTED",
                )

        if payload.status == "active":
            auth_user = await self._call_internal_service(
                "GET",
                target_service="auth",
                base_url=self._settings.AUTH_SERVICE_URL,
                path="/internal/v1/auth/users/lookup",
                params={"user_id": str(target.auth_user_id)},
                correlation_id=actor.correlation_id,
            )
            if auth_user.get("status") != "active":
                raise ConflictException("Cannot reactivate operator while Auth account is inactive.", error_code="AUTH_ACCOUNT_INACTIVE")

        target.status = payload.status
        if payload.status in ("suspended", "deactivated"):
            target.suspended_by = actor.user_id
            target.suspended_reason = payload.reason
            target.suspended_at = datetime.now(UTC)

            await self._call_internal_service(
                "DELETE",
                target_service="authorization",
                base_url=self._settings.AUTHORIZATION_SERVICE_URL,
                path=f"/internal/v1/authorization/platform/assignments/{target.auth_user_id}",
                json_body={"reason": payload.reason, "actor_user_id": str(actor.user_id) if actor.user_id else None},
                correlation_id=actor.correlation_id,
            )
            await self._call_internal_service(
                "PATCH",
                target_service="auth",
                base_url=self._settings.AUTH_SERVICE_URL,
                path=f"/internal/v1/auth/users/{target.auth_user_id}/status",
                json_body={"status": payload.status, "reason": payload.reason},
                correlation_id=actor.correlation_id,
            )
        elif payload.status == "active" and prev_status in ("suspended", "invited"):
            target.suspended_by = None
            target.suspended_reason = None
            target.suspended_at = None
            role_code = _OPERATOR_ROLE_MAP[target.operator_category]
            await self._call_internal_service(
                "POST",
                target_service="authorization",
                base_url=self._settings.AUTHORIZATION_SERVICE_URL,
                path="/internal/v1/authorization/platform/assignments",
                json_body={
                    "user_id": str(target.auth_user_id),
                    "role_code": role_code,
                    "actor_user_id": str(actor.user_id) if actor.user_id else None,
                    "reason": payload.reason,
                },
                correlation_id=actor.correlation_id,
            )

        await self._write_audit(
            session,
            actor=actor,
            action="platform.operator.status_changed",
            resource_type="platform_operator",
            resource_id=str(target.id),
            before_state={"status": prev_status},
            after_state={"status": target.status, "reason": payload.reason},
        )
        session.add(
            build_outbox_record(
                PlatformOutboxEvent,
                event_name="platform.operator.status_changed.v1",
                correlation_id=actor.correlation_id,
                payload={
                    "operator_id": str(target.id),
                    "auth_user_id": str(target.auth_user_id),
                    "previous_status": prev_status,
                    "new_status": target.status,
                    "reason": payload.reason,
                },
            )
        )
        await session.flush()
        await session.refresh(target)
        return self._to_operator_public(target)

    # ------------------------------------------------------------------
    # FR-B: Global Platform Settings
    # ------------------------------------------------------------------

    async def list_settings(self, session: AsyncSession, *, category: str | None = None) -> list[SettingPublic]:
        stmt = select(PlatformSetting)
        if category:
            stmt = stmt.where(PlatformSetting.category == category)
        rows = list((await session.scalars(stmt.order_by(PlatformSetting.key.asc()))).all())
        return [self._to_setting_public(r) for r in rows]

    async def get_setting_internal(self, session: AsyncSession, *, key: str) -> SettingPublic:
        cleaned = key.strip().lower()
        row = await session.scalar(select(PlatformSetting).where(PlatformSetting.key == cleaned))
        if row is None:
            raise NotFoundException("Platform setting not found.")
        return self._to_setting_public(row)

    async def upsert_setting(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        key: str,
        payload: SettingUpsertRequest,
    ) -> SettingPublic:
        cleaned_key = key.strip().lower()
        if not _SETTING_KEY_RE.match(cleaned_key):
            raise ValidationException("Invalid setting key format.")
        if _contains_secret_pattern(cleaned_key, payload.value_json):
            raise ValidationException(
                "Secret-like keys or credential material cannot be stored in platform settings.",
                error_code="SECRET_STORAGE_FORBIDDEN",
            )

        redis = self._require_redis()
        existing = await session.scalar(
            select(PlatformSetting).where(PlatformSetting.key == cleaned_key).with_for_update()
        )
        prev_val: Any = None
        if existing is not None:
            if not existing.is_runtime_mutable:
                raise ForbiddenException("Setting is locked against runtime modification.")
            if payload.expected_version is not None and payload.expected_version != existing.version:
                raise ConflictException("Setting version conflict; reload before updating.", error_code="SETTING_VERSION_CONFLICT")
            prev_val = existing.value_json
            existing.category = payload.category
            existing.value_type = payload.value_type
            existing.value_json = payload.value_json
            existing.description = payload.description
            existing.is_public = payload.is_public
            existing.is_runtime_mutable = payload.is_runtime_mutable
            existing.version += 1
            existing.updated_by = actor.user_id
            setting = existing
        else:
            setting = PlatformSetting(
                key=cleaned_key,
                category=payload.category,
                value_type=payload.value_type,
                value_json=payload.value_json,
                description=payload.description,
                is_public=payload.is_public,
                is_runtime_mutable=payload.is_runtime_mutable,
                version=1,
                updated_by=actor.user_id,
            )
            session.add(setting)
        await session.flush()

        session.add(
            PlatformSettingHistory(
                setting_id=setting.id,
                setting_key=setting.key,
                version=setting.version,
                previous_value=prev_val,
                new_value=setting.value_json,
                reason=payload.reason,
                changed_by=actor.user_id,
            )
        )
        await self._write_audit(
            session,
            actor=actor,
            action="platform.setting.updated",
            resource_type="platform_setting",
            resource_id=setting.key,
            before_state={"value": prev_val} if prev_val is not None else None,
            after_state={"value": setting.value_json, "version": setting.version},
        )
        session.add(
            build_outbox_record(
                PlatformOutboxEvent,
                event_name="platform.setting.updated.v1",
                correlation_id=actor.correlation_id,
                payload={"key": setting.key, "category": setting.category, "version": setting.version},
            )
        )
        try:
            await redis.delete(_setting_cache_key(setting.key))
        except (RedisError, OSError, TimeoutError) as exc:
            raise ServiceUnavailableException("Setting cache invalidation failed.", error_code="AUTH_DEPENDENCY_UNAVAILABLE") from exc
        await session.flush()
        await session.refresh(setting)
        return self._to_setting_public(setting)

    # ------------------------------------------------------------------
    # FR-C: Step-0 Crash-Safe Hospital Onboarding Orchestration
    # ------------------------------------------------------------------

    async def start_or_replay_onboarding(
        self,
        *,
        actor: ActorContext,
        payload: HospitalOnboardRequest,
        idempotency_key: str | None,
    ) -> OnboardingWorkflowPublic:
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationException("Idempotency-Key header is required.", error_code="IDEMPOTENCY_KEY_REQUIRED")
        cleaned_key = idempotency_key.strip()[:128]
        # Never store or hash plaintext password into persisted records.
        safe_summary = payload.model_dump(mode="json", exclude={"owner_password"})
        req_hash = _sha256_canonical(safe_summary)

        # Step 0: Commit durable workflow row FIRST before any downstream HTTP call.
        async with self.internal_db_manager.session(internal_service=True) as s0:
            existing = await s0.scalar(
                select(OnboardingWorkflow).where(OnboardingWorkflow.idempotency_key == cleaned_key).with_for_update()
            )
            if existing is not None:
                if existing.request_hash != req_hash:
                    raise ConflictException("Idempotency-Key reused with altered onboarding request.", error_code="IDEMPOTENCY_KEY_CONFLICT")
                if existing.status == "completed":
                    return self._to_workflow_public(existing)
                if existing.status == "aborted_compensated":
                    raise ConflictException("Aborted workflow cannot be replayed.", error_code="WORKFLOW_ABORTED")
                wf_id = existing.id
            else:
                plan = await s0.scalar(
                    select(SubscriptionPlan).where(SubscriptionPlan.code == payload.plan_code, SubscriptionPlan.is_active.is_(True))
                )
                if plan is None:
                    raise NotFoundException(f"Active subscription plan '{payload.plan_code}' not found.", error_code="PLAN_NOT_FOUND")
                wf = OnboardingWorkflow(
                    idempotency_key=cleaned_key,
                    request_hash=req_hash,
                    hospital_code=payload.code,
                    status="initiated",
                    current_step="step_1_auth",
                    completed_steps=[],
                    initiated_by=actor.user_id,
                    request_payload_summary=safe_summary,
                )
                s0.add(wf)
                await s0.flush()
                wf_id = wf.id

        return await self._execute_onboarding_saga(wf_id=wf_id, actor=actor, owner_password=payload.owner_password)

    async def list_onboarding_workflows(self, session: AsyncSession) -> list[OnboardingWorkflowPublic]:
        rows = list((await session.scalars(select(OnboardingWorkflow).order_by(OnboardingWorkflow.created_at.desc()))).all())
        return [self._to_workflow_public(r) for r in rows]

    async def get_onboarding_workflow(self, session: AsyncSession, *, workflow_id: UUID) -> OnboardingWorkflowPublic:
        row = await session.scalar(select(OnboardingWorkflow).where(OnboardingWorkflow.id == workflow_id))
        if row is None:
            raise NotFoundException("Onboarding workflow not found.")
        return self._to_workflow_public(row)

    async def resume_onboarding(self, *, actor: ActorContext, workflow_id: UUID) -> OnboardingWorkflowPublic:
        async with self.internal_db_manager.session(internal_service=True) as s:
            wf = await s.get(OnboardingWorkflow, workflow_id)
            if wf is None:
                raise NotFoundException("Onboarding workflow not found.")
            if wf.status == "completed":
                return self._to_workflow_public(wf)
            if wf.status == "aborted_compensated":
                raise ConflictException("Aborted workflow cannot be resumed.", error_code="WORKFLOW_ABORTED")
        return await self._execute_onboarding_saga(wf_id=workflow_id, actor=actor, owner_password=None)

    async def abort_onboarding(
        self,
        *,
        actor: ActorContext,
        workflow_id: UUID,
        reason: str,
    ) -> OnboardingWorkflowPublic:
        async with self.internal_db_manager.session(internal_service=True) as s:
            wf = await s.scalar(select(OnboardingWorkflow).where(OnboardingWorkflow.id == workflow_id).with_for_update())
            if wf is None:
                raise NotFoundException("Onboarding workflow not found.")
            if wf.status == "completed":
                raise ConflictException("Completed workflow cannot be aborted.", error_code="WORKFLOW_ALREADY_COMPLETED")
            if wf.status == "aborted_compensated":
                return self._to_workflow_public(wf)

            if wf.tenant_id is not None:
                await self._call_internal_service(
                    "PATCH",
                    target_service="tenant",
                    base_url=self._settings.TENANT_SERVICE_URL,
                    path=f"/internal/v1/tenant/hospitals/{wf.tenant_id}/lifecycle",
                    json_body={"status": "archived", "reason": f"onboarding_aborted: {reason}"},
                    correlation_id=actor.correlation_id,
                )
                d_row = await s.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == wf.tenant_id))
                if d_row is not None:
                    d_row.lifecycle_status = "archived"

            wf.status = "aborted_compensated"
            wf.current_step = "aborted"
            wf.failure_code = "ABORTED_BY_OPERATOR"
            wf.failure_detail = reason
            await self._write_audit(
                s,
                actor=actor,
                action="platform.onboarding.aborted",
                resource_type="onboarding_workflow",
                resource_id=str(wf.id),
                target_tenant_id=wf.tenant_id,
                after_state={"status": wf.status, "reason": reason},
            )
            s.add(
                build_outbox_record(
                    PlatformOutboxEvent,
                    event_name="platform.onboarding.aborted.v1",
                    tenant_id=wf.tenant_id,
                    correlation_id=actor.correlation_id,
                    payload={"workflow_id": str(wf.id), "tenant_id": str(wf.tenant_id) if wf.tenant_id else None, "reason": reason},
                )
            )
            await s.flush()
            await s.refresh(wf)
            return self._to_workflow_public(wf)

    async def _execute_onboarding_saga(
        self,
        *,
        wf_id: UUID,
        actor: ActorContext,
        owner_password: str | None,
    ) -> OnboardingWorkflowPublic:
        async with self.internal_db_manager.session(internal_service=True) as s:
            wf = await s.get(OnboardingWorkflow, wf_id)
            assert wf is not None
            summary = dict(wf.request_payload_summary)
            plan = await s.scalar(select(SubscriptionPlan).where(SubscriptionPlan.code == summary["plan_code"]))
            if plan is None:
                raise NotFoundException("Subscription plan not found.", error_code="PLAN_NOT_FOUND")
            plan_snapshot = {
                "id": plan.id,
                "code": plan.code,
                "currency_code": plan.currency_code,
                "monthly_price_minor": plan.monthly_price_minor,
                "annual_price_minor": plan.annual_price_minor,
                "default_max_branches": plan.default_max_branches,
                "default_max_users": plan.default_max_users,
                "trial_days": plan.trial_days,
            }
            auth_user_id = wf.auth_user_id
            tenant_id = wf.tenant_id
            primary_branch_id = wf.primary_branch_id

        # Step 1: Auth user resolution / provisioning
        if auth_user_id is None:
            try:
                existing_auth = await self._call_internal_service(
                    "GET",
                    target_service="auth",
                    base_url=self._settings.AUTH_SERVICE_URL,
                    path="/internal/v1/auth/users/lookup",
                    params={"email": summary["owner_email"]},
                    correlation_id=actor.correlation_id,
                )
                if not summary.get("allow_existing_owner_user"):
                    await self._mark_wf_failed(wf_id, step="step_1_auth", code="IDENTITY_ALREADY_EXISTS", detail="Owner email already registered in Auth.")
                    raise ConflictException("Owner email already exists; pass allow_existing_owner_user=True to link.", error_code="IDENTITY_ALREADY_EXISTS")
                auth_user_id = UUID(str(existing_auth["id"]))
            except NotFoundException:
                try:
                    created = await self._call_internal_service(
                        "POST",
                        target_service="auth",
                        base_url=self._settings.AUTH_SERVICE_URL,
                        path="/internal/v1/auth/users",
                        json_body={
                            "email": summary["owner_email"],
                            "username": summary.get("owner_username"),
                            "password": owner_password,
                            "require_verification": owner_password is None,
                            "must_change_password": owner_password is None,
                        },
                        idempotency_key=f"onboard:{wf_id}:auth",
                        correlation_id=actor.correlation_id,
                    )
                    auth_user_id = UUID(str(created["id"]))
                except Exception as exc:
                    await self._mark_wf_failed(wf_id, step="step_1_auth", code=getattr(exc, "error_code", "AUTH_PROVISION_FAILED"), detail=str(exc))
                    raise

            async with self.internal_db_manager.session(internal_service=True) as s1:
                wf1 = await s1.get(OnboardingWorkflow, wf_id)
                assert wf1 is not None
                wf1.auth_user_id = auth_user_id
                wf1.status = "auth_provisioned"
                wf1.current_step = "step_2_tenant"
                wf1.completed_steps = sorted(set([*wf1.completed_steps, "step_1_auth"]))
                wf1.failure_code = None
                wf1.failure_detail = None

        # Step 2: Tenant hospital + primary branch + bootstrap membership
        now = datetime.now(UTC)
        trial_days = int(plan_snapshot["trial_days"])
        license_exp = (now + timedelta(days=trial_days)) if trial_days > 0 else (now + timedelta(days=365 if summary["billing_cycle"] == "annual" else 30))
        if tenant_id is None:
            try:
                ten_res = await self._call_internal_service(
                    "POST",
                    target_service="tenant",
                    base_url=self._settings.TENANT_SERVICE_URL,
                    path="/internal/v1/tenant/hospitals",
                    json_body={
                        "code": summary["code"],
                        "name": summary["name"],
                        "legal_name": summary["legal_name"],
                        "registration_number": summary.get("registration_number"),
                        "timezone": summary["timezone"],
                        "country_code": summary["country_code"],
                        "currency_code": summary["currency_code"],
                        "subscription_tier": plan_snapshot["code"],
                        "max_branches": plan_snapshot["default_max_branches"],
                        "max_users": plan_snapshot["default_max_users"],
                        "license_expires_at": license_exp.isoformat(),
                        "settings": summary.get("settings", {}),
                        "bootstrap_owner_user_id": str(auth_user_id),
                        "initial_branch_code": summary["initial_branch_code"],
                        "initial_branch_name": summary["initial_branch_name"],
                    },
                    idempotency_key=f"onboard:{wf_id}:tenant",
                    correlation_id=actor.correlation_id,
                )
                tenant_id = UUID(str(ten_res["hospital"]["id"]))
                primary_branch_id = UUID(str(ten_res["primary_branch"]["id"]))
            except Exception as exc:
                await self._mark_wf_failed(wf_id, step="step_2_tenant", code=getattr(exc, "error_code", "TENANT_ONBOARD_FAILED"), detail=str(exc))
                raise

            async with self.internal_db_manager.session(internal_service=True) as s2:
                wf2 = await s2.get(OnboardingWorkflow, wf_id)
                assert wf2 is not None
                wf2.tenant_id = tenant_id
                wf2.primary_branch_id = primary_branch_id
                wf2.status = "tenant_provisioned"
                wf2.current_step = "step_3_authz"
                wf2.completed_steps = sorted(set([*wf2.completed_steps, "step_2_tenant"]))

        # Step 3: Authorization bootstrap-owner provisioning
        try:
            await self._call_internal_service(
                "POST",
                target_service="authorization",
                base_url=self._settings.AUTHORIZATION_SERVICE_URL,
                path="/internal/v1/authorization/bootstrap-owner",
                json_body={
                    "tenant_id": str(tenant_id),
                    "user_id": str(auth_user_id),
                    "reason": f"Platform onboarding {wf_id}",
                },
                correlation_id=actor.correlation_id,
            )
        except Exception as exc:
            await self._mark_wf_failed(wf_id, step="step_3_authz", code=getattr(exc, "error_code", "AUTHZ_BOOTSTRAP_FAILED"), detail=str(exc))
            raise

        # Step 4: Finalize local Subscription, Directory, Usage Counters, Audit & Outbox
        async with self.internal_db_manager.session(internal_service=True) as sf:
            wf_final = await sf.scalar(select(OnboardingWorkflow).where(OnboardingWorkflow.id == wf_id).with_for_update())
            assert wf_final is not None
            assert tenant_id is not None

            sub = await sf.scalar(
                select(HospitalSubscription).where(
                    HospitalSubscription.tenant_id == tenant_id,
                    HospitalSubscription.status.notin_(("cancelled", "expired")),
                )
            )
            if sub is None:
                is_trial = trial_days > 0
                cycle = summary["billing_cycle"]
                price_minor = int(plan_snapshot["annual_price_minor"] if cycle == "annual" else plan_snapshot["monthly_price_minor"])
                period_end = now + timedelta(days=trial_days if is_trial else (365 if cycle == "annual" else 30))
                sub = HospitalSubscription(
                    tenant_id=tenant_id,
                    plan_id=plan_snapshot["id"],
                    status="trialing" if is_trial else "active",
                    billing_cycle=cycle,
                    currency_code=plan_snapshot["currency_code"],
                    contracted_price_minor=price_minor,
                    trial_ends_at=period_end if is_trial else None,
                    current_period_start=now,
                    current_period_end=period_end,
                )
                sf.add(sub)
                await sf.flush()

            hdir = await sf.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == tenant_id))
            if hdir is None:
                sf.add(
                    HospitalDirectory(
                        tenant_id=tenant_id,
                        code=summary["code"],
                        name=summary["name"],
                        country_code=summary["country_code"],
                        lifecycle_status="active",
                        source_lifecycle_version=1,
                        entitlement_version=1,
                        subscription_tier=plan_snapshot["code"],
                        max_branches=plan_snapshot["default_max_branches"],
                        max_users=plan_snapshot["default_max_users"],
                        license_expires_at=license_exp,
                        primary_branch_id=primary_branch_id,
                        last_event_at=now,
                    )
                )
            for mkey, val, lim in (
                ("branches_active", 1, plan_snapshot["default_max_branches"]),
                ("users_active", 1, plan_snapshot["default_max_users"]),
            ):
                stmt = (
                    pg_insert(TenantUsageCounter)
                    .values(
                        id=uuid4(),
                        tenant_id=tenant_id,
                        metric_key=mkey,
                        period_key="current",
                        current_value=val,
                        quota_limit=lim,
                        reconciled_at=now,
                    )
                    .on_conflict_do_nothing(index_elements=["tenant_id", "metric_key", "period_key"])
                )
                await sf.execute(stmt)

            wf_final.subscription_id = sub.id
            wf_final.status = "completed"
            wf_final.current_step = "completed"
            wf_final.completed_steps = sorted(set([*wf_final.completed_steps, "step_3_authz", "step_4_local"]))
            wf_final.failure_code = None
            wf_final.failure_detail = None
            snapshot = {
                "workflow_id": str(wf_final.id),
                "tenant_id": str(tenant_id),
                "primary_branch_id": str(primary_branch_id),
                "auth_user_id": str(auth_user_id),
                "subscription_id": str(sub.id),
                "plan_code": plan_snapshot["code"],
            }
            wf_final.response_snapshot = snapshot

            await self._write_audit(
                sf,
                actor=actor,
                action="platform.hospital.onboarded",
                resource_type="onboarding_workflow",
                resource_id=str(wf_final.id),
                target_tenant_id=tenant_id,
                after_state=snapshot,
            )
            sf.add(
                build_outbox_record(
                    PlatformOutboxEvent,
                    event_name="platform.hospital.onboarded.v1",
                    tenant_id=tenant_id,
                    correlation_id=actor.correlation_id,
                    payload=snapshot,
                )
            )
            await self._bump_entitlement_cache_fence(sf, tenant_id=tenant_id)
            await sf.flush()
            await sf.refresh(wf_final)
            return self._to_workflow_public(wf_final)

    async def _mark_wf_failed(self, wf_id: UUID, *, step: str, code: str, detail: str) -> None:
        async with self.internal_db_manager.session(internal_service=True) as s:
            wf = await s.get(OnboardingWorkflow, wf_id)
            if wf is not None:
                wf.status = "failed_retryable"
                wf.current_step = step
                wf.failure_code = str(code)[:64]
                wf.failure_detail = str(detail)[:500]
                wf.retry_count += 1

    # ------------------------------------------------------------------
    # FR-D: Hospital Directory, Lifecycle & Trial Governance
    # ------------------------------------------------------------------

    async def list_hospitals(
        self,
        session: AsyncSession,
        *,
        status_filter: str | None = None,
        tier: str | None = None,
    ) -> list[HospitalDirectoryPublic]:
        stmt = select(HospitalDirectory)
        if status_filter:
            stmt = stmt.where(HospitalDirectory.lifecycle_status == status_filter)
        if tier:
            stmt = stmt.where(HospitalDirectory.subscription_tier == tier.strip().lower())
        rows = list((await session.scalars(stmt.order_by(HospitalDirectory.created_at.desc()))).all())
        return [self._to_directory_public(r) for r in rows]

    async def get_hospital(self, session: AsyncSession, *, tenant_id: UUID) -> HospitalDirectoryPublic:
        row = await session.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == tenant_id))
        if row is None:
            raise NotFoundException("Hospital directory entry not found.", error_code="TENANT_NOT_FOUND")
        return self._to_directory_public(row)

    async def update_hospital_lifecycle(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        tenant_id: UUID,
        payload: HospitalLifecycleUpdateRequest,
    ) -> HospitalDirectoryPublic:
        hdir = await session.scalar(
            select(HospitalDirectory).where(HospitalDirectory.tenant_id == tenant_id).with_for_update()
        )
        if hdir is None:
            raise NotFoundException("Hospital directory entry not found.", error_code="TENANT_NOT_FOUND")

        if payload.status != hdir.lifecycle_status:
            allowed = _LIFECYCLE_TRANSITIONS.get(hdir.lifecycle_status, set())
            if payload.status not in allowed:
                raise ConflictException(
                    f"Cannot transition hospital from '{hdir.lifecycle_status}' to '{payload.status}'.",
                    error_code="INVALID_LIFECYCLE_TRANSITION",
                )
        if payload.status == "archived" and payload.confirmation_code != hdir.code:
            raise ValidationException(
                "Archiving a hospital requires confirmation_code matching the hospital code.",
                error_code="ARCHIVE_CONFIRMATION_REQUIRED",
            )

        await self._call_internal_service(
            "PATCH",
            target_service="tenant",
            base_url=self._settings.TENANT_SERVICE_URL,
            path=f"/internal/v1/tenant/hospitals/{tenant_id}/lifecycle",
            json_body={"status": payload.status, "reason": payload.reason},
            correlation_id=actor.correlation_id,
        )

        prev_status = hdir.lifecycle_status
        hdir.lifecycle_status = payload.status
        hdir.source_lifecycle_version += 1
        hdir.last_event_at = datetime.now(UTC)

        await self._write_audit(
            session,
            actor=actor,
            action="platform.hospital.lifecycle_governed",
            resource_type="platform_hospital",
            resource_id=str(tenant_id),
            target_tenant_id=tenant_id,
            before_state={"status": prev_status},
            after_state={"status": payload.status, "reason": payload.reason},
        )
        session.add(
            build_outbox_record(
                PlatformOutboxEvent,
                event_name="platform.hospital.lifecycle_governed.v1",
                tenant_id=tenant_id,
                correlation_id=actor.correlation_id,
                payload={"tenant_id": str(tenant_id), "previous_status": prev_status, "new_status": payload.status, "reason": payload.reason},
            )
        )
        await session.flush()
        await self._bump_entitlement_cache_fence(session, tenant_id=tenant_id)
        await session.flush()
        await session.refresh(hdir)
        return self._to_directory_public(hdir)

    async def extend_hospital_trial(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        tenant_id: UUID,
        payload: TrialExtendRequest,
    ) -> SubscriptionPublic:
        sub = await session.scalar(
            select(HospitalSubscription)
            .where(HospitalSubscription.tenant_id == tenant_id, HospitalSubscription.status == "trialing")
            .with_for_update()
        )
        if sub is None:
            raise NotFoundException("Active trialing subscription not found for hospital.")

        base_dt = sub.trial_ends_at or sub.current_period_end
        new_end = base_dt + timedelta(days=payload.extra_days)
        sub.trial_ends_at = new_end
        sub.current_period_end = new_end
        sub.version += 1

        hdir = await session.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == tenant_id).with_for_update())
        if hdir is not None:
            hdir.license_expires_at = new_end

        await self._call_internal_service(
            "PATCH",
            target_service="tenant",
            base_url=self._settings.TENANT_SERVICE_URL,
            path=f"/internal/v1/tenant/hospitals/{tenant_id}/limits",
            json_body={"license_expires_at": new_end.isoformat(), "reason": payload.reason},
            correlation_id=actor.correlation_id,
        )
        await self._write_audit(
            session,
            actor=actor,
            action="platform.hospital.trial_extended",
            resource_type="hospital_subscription",
            resource_id=str(sub.id),
            target_tenant_id=tenant_id,
            before_state={"trial_ends_at": base_dt.isoformat()},
            after_state={"trial_ends_at": new_end.isoformat(), "reason": payload.reason},
        )
        plan = await session.get(SubscriptionPlan, sub.plan_id)
        return self._to_subscription_public(sub, plan.code if plan else "trial")

    # ------------------------------------------------------------------
    # FR-E: SaaS Plans, Subscriptions, Invoices & Immutable Ledger
    # ------------------------------------------------------------------

    async def list_plans(self, session: AsyncSession) -> list[PlanPublic]:
        plans = list((await session.scalars(select(SubscriptionPlan).order_by(SubscriptionPlan.tier_rank.asc()))).all())
        out: list[PlanPublic] = []
        for p in plans:
            ents = list((await session.scalars(select(PlanEntitlement).where(PlanEntitlement.plan_id == p.id))).all())
            out.append(self._to_plan_public(p, ents))
        return out

    async def create_plan(self, session: AsyncSession, *, actor: ActorContext, payload: PlanCreateRequest) -> PlanPublic:
        if await session.scalar(select(SubscriptionPlan).where(SubscriptionPlan.code == payload.code)) is not None:
            raise ConflictException("Subscription plan code already exists.", error_code="PLAN_ALREADY_EXISTS")
        plan = SubscriptionPlan(
            code=payload.code,
            name=payload.name.strip(),
            description=payload.description.strip(),
            tier_rank=payload.tier_rank,
            monthly_price_minor=payload.monthly_price_minor,
            annual_price_minor=payload.annual_price_minor,
            currency_code=payload.currency_code,
            default_max_branches=payload.default_max_branches,
            default_max_users=payload.default_max_users,
            default_storage_gb=payload.default_storage_gb,
            default_api_quota_monthly=payload.default_api_quota_monthly,
            trial_days=payload.trial_days,
            is_public=payload.is_public,
        )
        session.add(plan)
        await session.flush()
        ents: list[PlanEntitlement] = []
        for item in payload.entitlements:
            pe = PlanEntitlement(
                plan_id=plan.id,
                feature_key=item.feature_key,
                enabled=item.enabled,
                quota_limit=item.quota_limit,
            )
            session.add(pe)
            ents.append(pe)
        await self._write_audit(
            session,
            actor=actor,
            action="platform.plan.created",
            resource_type="subscription_plan",
            resource_id=str(plan.id),
            after_state={"code": plan.code, "monthly_price_minor": plan.monthly_price_minor},
        )
        await session.flush()
        return self._to_plan_public(plan, ents)

    async def update_plan(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        plan_id: UUID,
        payload: PlanUpdateRequest,
    ) -> PlanPublic:
        plan = await session.scalar(select(SubscriptionPlan).where(SubscriptionPlan.id == plan_id).with_for_update())
        if plan is None:
            raise NotFoundException("Subscription plan not found.")
        if payload.name is not None:
            plan.name = payload.name.strip()
        if payload.description is not None:
            plan.description = payload.description.strip()
        if payload.monthly_price_minor is not None:
            plan.monthly_price_minor = payload.monthly_price_minor
        if payload.annual_price_minor is not None:
            plan.annual_price_minor = payload.annual_price_minor
        if payload.default_max_branches is not None:
            plan.default_max_branches = payload.default_max_branches
        if payload.default_max_users is not None:
            plan.default_max_users = payload.default_max_users
        if payload.is_active is not None:
            if not payload.is_active:
                in_use = int(
                    (
                        await session.scalar(
                            select(func.count(HospitalSubscription.id)).where(
                                HospitalSubscription.plan_id == plan.id,
                                HospitalSubscription.status.notin_(("cancelled", "expired")),
                            )
                        )
                    )
                    or 0
                )
                if in_use > 0:
                    raise ConflictException("Plan is referenced by active hospital subscriptions.", error_code="PLAN_IN_USE")
            plan.is_active = payload.is_active

        ents = list((await session.scalars(select(PlanEntitlement).where(PlanEntitlement.plan_id == plan.id))).all())
        if payload.entitlements is not None:
            by_fk = {e.feature_key: e for e in ents}
            for item in payload.entitlements:
                if item.feature_key in by_fk:
                    by_fk[item.feature_key].enabled = item.enabled
                    by_fk[item.feature_key].quota_limit = item.quota_limit
                else:
                    pe = PlanEntitlement(
                        plan_id=plan.id,
                        feature_key=item.feature_key,
                        enabled=item.enabled,
                        quota_limit=item.quota_limit,
                    )
                    session.add(pe)
                    ents.append(pe)

        await self._write_audit(
            session,
            actor=actor,
            action="platform.plan.updated",
            resource_type="subscription_plan",
            resource_id=str(plan.id),
            after_state={"code": plan.code, "is_active": plan.is_active},
        )
        await session.flush()
        if payload.entitlements is not None:
            affected_tids = list(
                (
                    await session.scalars(
                        select(HospitalSubscription.tenant_id).where(
                            HospitalSubscription.plan_id == plan.id,
                            HospitalSubscription.status.notin_(("cancelled", "expired")),
                        )
                    )
                ).all()
            )
            for tid in affected_tids:
                await self._bump_entitlement_cache_fence(session, tenant_id=tid)
        return self._to_plan_public(plan, ents)

    async def get_hospital_subscription(self, session: AsyncSession, *, tenant_id: UUID) -> SubscriptionPublic:
        sub = await session.scalar(
            select(HospitalSubscription).where(
                HospitalSubscription.tenant_id == tenant_id,
                HospitalSubscription.status.notin_(("cancelled", "expired")),
            )
        )
        if sub is None:
            raise NotFoundException("Active hospital subscription not found.")
        plan = await session.get(SubscriptionPlan, sub.plan_id)
        return self._to_subscription_public(sub, plan.code if plan else "unknown")

    async def change_hospital_plan(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        tenant_id: UUID,
        payload: SubscriptionChangePlanRequest,
        idempotency_key: str | None,
    ) -> SubscriptionPublic:
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationException("Idempotency-Key header is required.", error_code="IDEMPOTENCY_KEY_REQUIRED")
        cleaned_key = idempotency_key.strip()[:128]
        req_hash = _sha256_canonical({"tenant_id": str(tenant_id), "op": "change_plan", **payload.model_dump(mode="json")})

        sub = await session.scalar(
            select(HospitalSubscription)
            .where(HospitalSubscription.tenant_id == tenant_id, HospitalSubscription.status.notin_(("cancelled", "expired")))
            .with_for_update()
        )
        if sub is None:
            raise NotFoundException("Active hospital subscription not found.")

        prior_plan_change = await session.scalar(
            select(PlatformAuditLog).where(
                PlatformAuditLog.action == "platform.subscription.plan_changed",
                PlatformAuditLog.target_tenant_id == tenant_id,
                PlatformAuditLog.after_state["idempotency_key"].as_string() == cleaned_key,
            )
        )
        if prior_plan_change is not None:
            if (prior_plan_change.after_state or {}).get("request_hash") != req_hash:
                raise ConflictException(
                    "Idempotency-Key reused with altered plan change request.",
                    error_code="IDEMPOTENCY_KEY_CONFLICT",
                )
            cur_plan = await session.get(SubscriptionPlan, sub.plan_id)
            return self._to_subscription_public(sub, cur_plan.code if cur_plan else payload.plan_code)

        target_plan = await session.scalar(
            select(SubscriptionPlan).where(SubscriptionPlan.code == payload.plan_code, SubscriptionPlan.is_active.is_(True))
        )
        if target_plan is None:
            raise NotFoundException("Target subscription plan not found or inactive.")
        if target_plan.currency_code != sub.currency_code:
            raise ValidationException("Plan change across currencies requires ending the current subscription contract.", error_code="CURRENCY_MISMATCH")

        cycle = payload.billing_cycle or sub.billing_cycle
        new_price = target_plan.annual_price_minor if cycle == "annual" else target_plan.monthly_price_minor
        old_price = sub.contracted_price_minor

        if payload.effective_at == "period_end":
            sub.pending_plan_id = target_plan.id
            sub.version += 1
        else:
            # Verify active branch/user usage against lower quota BEFORE syncing downgrade.
            usage = await self._call_internal_service(
                "GET",
                target_service="tenant",
                base_url=self._settings.TENANT_SERVICE_URL,
                path=f"/internal/v1/tenant/hospitals/{tenant_id}/usage",
                correlation_id=actor.correlation_id,
            )
            if int(usage["branches_active"]) > target_plan.default_max_branches or int(usage["memberships_active"]) > target_plan.default_max_users:
                raise ConflictException(
                    "Hospital current branch/user usage exceeds target plan quotas; use effective_at='period_end' or reduce usage first.",
                    error_code="QUOTA_EXCEEDED",
                )

            now = datetime.now(UTC)
            if new_price > old_price:
                total_sec = max(1, int((sub.current_period_end - sub.current_period_start).total_seconds()))
                rem_sec = max(0, int((sub.current_period_end - now).total_seconds()))
                prorated = _round_minor_proration(new_price - old_price, rem_sec, total_sec)
                if prorated > 0:
                    await self._create_invoice_locked(
                        session,
                        actor=actor,
                        sub=sub,
                        idempotency_key=f"prorate:{cleaned_key[:100]}",
                        subtotal_minor=prorated,
                        discount_minor=0,
                        tax_minor=0,
                        due_days=15,
                        notes=f"Prorated upgrade to {target_plan.code}",
                    )

            sub.plan_id = target_plan.id
            sub.billing_cycle = cycle
            sub.contracted_price_minor = new_price
            sub.custom_max_branches = None
            sub.custom_max_users = None
            sub.pending_plan_id = None
            sub.status = "active"
            sub.version += 1

            await self._call_internal_service(
                "PATCH",
                target_service="tenant",
                base_url=self._settings.TENANT_SERVICE_URL,
                path=f"/internal/v1/tenant/hospitals/{tenant_id}/limits",
                json_body={
                    "subscription_tier": target_plan.code,
                    "max_branches": target_plan.default_max_branches,
                    "max_users": target_plan.default_max_users,
                    "reason": payload.reason,
                },
                idempotency_key=f"limits:{cleaned_key[:100]}",
                correlation_id=actor.correlation_id,
            )

            hdir = await session.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == tenant_id).with_for_update())
            if hdir is not None:
                hdir.subscription_tier = target_plan.code
                hdir.max_branches = target_plan.default_max_branches
                hdir.max_users = target_plan.default_max_users

            session.add(
                build_outbox_record(
                    PlatformOutboxEvent,
                    event_name="platform.subscription.limits_updated.v1",
                    tenant_id=tenant_id,
                    correlation_id=actor.correlation_id,
                    payload={
                        "tenant_id": str(tenant_id),
                        "subscription_tier": target_plan.code,
                        "max_branches": target_plan.default_max_branches,
                        "max_users": target_plan.default_max_users,
                    },
                )
            )

        await self._write_audit(
            session,
            actor=actor,
            action="platform.subscription.plan_changed",
            resource_type="hospital_subscription",
            resource_id=str(sub.id),
            target_tenant_id=tenant_id,
            after_state={
                "plan_code": target_plan.code,
                "effective_at": payload.effective_at,
                "idempotency_key": cleaned_key,
                "request_hash": req_hash,
            },
        )
        session.add(
            build_outbox_record(
                PlatformOutboxEvent,
                event_name="platform.subscription.updated.v1",
                tenant_id=tenant_id,
                correlation_id=actor.correlation_id,
                payload={"subscription_id": str(sub.id), "tenant_id": str(tenant_id), "plan_code": target_plan.code},
            )
        )
        await session.flush()
        if payload.effective_at == "immediate":
            await self._bump_entitlement_cache_fence(session, tenant_id=tenant_id)
            await session.flush()
        return self._to_subscription_public(sub, target_plan.code)

    async def create_invoice(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        tenant_id: UUID,
        payload: InvoiceCreateRequest,
        idempotency_key: str | None,
    ) -> InvoicePublic:
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationException("Idempotency-Key header is required.", error_code="IDEMPOTENCY_KEY_REQUIRED")
        cleaned_key = idempotency_key.strip()[:128]
        req_hash = _sha256_canonical({"tenant_id": str(tenant_id), **payload.model_dump(mode="json")})

        sub = await session.scalar(
            select(HospitalSubscription)
            .where(HospitalSubscription.tenant_id == tenant_id, HospitalSubscription.status.notin_(("cancelled", "expired")))
            .with_for_update()
        )
        if sub is None:
            raise NotFoundException("Active hospital subscription not found.")
        # Re-check idempotency AFTER locking subscription row to serialize concurrent duplicates cleanly.
        existing = await session.scalar(select(SubscriptionInvoice).where(SubscriptionInvoice.idempotency_key == cleaned_key))
        if existing is not None:
            if existing.request_hash != req_hash:
                raise ConflictException("Idempotency-Key reused with different invoice payload.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == existing.id))).all())
            return self._to_invoice_public(existing, entries)
        inv = await self._create_invoice_locked(
            session,
            actor=actor,
            sub=sub,
            idempotency_key=cleaned_key,
            subtotal_minor=payload.subtotal_minor,
            discount_minor=payload.discount_minor,
            tax_minor=payload.tax_minor,
            due_days=payload.due_days,
            notes=payload.notes,
        )
        entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
        return self._to_invoice_public(inv, entries)

    async def _create_invoice_locked(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        sub: HospitalSubscription,
        idempotency_key: str,
        subtotal_minor: int,
        discount_minor: int,
        tax_minor: int,
        due_days: int,
        notes: str | None,
    ) -> SubscriptionInvoice:
        now = datetime.now(UTC)
        total = subtotal_minor - discount_minor + tax_minor
        req_hash = _sha256_canonical(
            {
                "tenant_id": str(sub.tenant_id),
                "subtotal_minor": subtotal_minor,
                "discount_minor": discount_minor,
                "tax_minor": tax_minor,
                "due_days": due_days,
                "notes": notes,
            }
        )
        inv = SubscriptionInvoice(
            invoice_number=f"UHMS-INV-{now.year}-{str(uuid4())[:8].upper()}",
            idempotency_key=idempotency_key,
            request_hash=req_hash,
            subscription_id=sub.id,
            tenant_id=sub.tenant_id,
            status="paid" if total == 0 else "open",
            currency_code=sub.currency_code,
            subtotal_minor=subtotal_minor,
            discount_minor=discount_minor,
            tax_minor=tax_minor,
            total_minor=total,
            amount_paid_minor=0,
            period_start=sub.current_period_start,
            period_end=sub.current_period_end,
            due_at=now + timedelta(days=due_days),
            paid_at=now if total == 0 else None,
            issued_by=actor.user_id,
        )
        session.add(inv)
        await session.flush()
        if total > 0:
            session.add(
                SubscriptionLedgerEntry(
                    idempotency_key=f"chg:{inv.id}",
                    request_hash=req_hash,
                    invoice_id=inv.id,
                    subscription_id=sub.id,
                    tenant_id=sub.tenant_id,
                    entry_type="charge",
                    settlement_source="system_invoice",
                    amount_minor=total,
                    currency_code=sub.currency_code,
                    recorded_by=actor.user_id,
                    notes=notes or "Subscription invoice charge",
                )
            )
            await session.flush()
        return inv

    async def list_hospital_invoices(self, session: AsyncSession, *, tenant_id: UUID) -> list[InvoicePublic]:
        invs = list(
            (
                await session.scalars(
                    select(SubscriptionInvoice)
                    .where(SubscriptionInvoice.tenant_id == tenant_id)
                    .order_by(SubscriptionInvoice.created_at.desc())
                )
            ).all()
        )
        res: list[InvoicePublic] = []
        for inv in invs:
            entries = list(
                (
                    await session.scalars(
                        select(SubscriptionLedgerEntry)
                        .where(SubscriptionLedgerEntry.invoice_id == inv.id)
                        .order_by(SubscriptionLedgerEntry.created_at.asc())
                    )
                ).all()
            )
            res.append(self._to_invoice_public(inv, entries))
        return res

    async def record_invoice_payment(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        invoice_id: UUID,
        payload: InvoicePaymentRequest,
        idempotency_key: str | None,
    ) -> InvoicePublic:
        """Record an administrative settlement (`admin_manual`) with strict idempotency & locking."""
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationException("Idempotency-Key header is required.", error_code="IDEMPOTENCY_KEY_REQUIRED")
        cleaned_key = idempotency_key.strip()[:128]
        req_hash = _sha256_canonical({"invoice_id": str(invoice_id), "op": "payment", **payload.model_dump(mode="json")})

        existing_entry = await session.scalar(
            select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.idempotency_key == cleaned_key)
        )
        if existing_entry is not None:
            if existing_entry.request_hash != req_hash:
                raise ConflictException("Idempotency-Key reused with altered payment payload.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            inv = await session.get(SubscriptionInvoice, existing_entry.invoice_id)
            assert inv is not None
            entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
            return self._to_invoice_public(inv, entries)

        # Deterministic lock ordering: HospitalSubscription -> SubscriptionInvoice.
        # `populate_existing` is required: `inv_peek` already put the invoice in the identity map, and a plain locked
        # SELECT would return that stale instance (e.g. `amount_paid_minor` from before a concurrent payment committed).
        inv_peek = await session.get(SubscriptionInvoice, invoice_id)
        if inv_peek is None:
            raise NotFoundException("Invoice not found.")
        sub = await session.scalar(
            select(HospitalSubscription).where(HospitalSubscription.id == inv_peek.subscription_id).with_for_update()
        )
        inv = await session.scalar(select(SubscriptionInvoice).where(SubscriptionInvoice.id == invoice_id).with_for_update().execution_options(populate_existing=True))
        assert sub is not None and inv is not None

        # Re-check inside lock so concurrent identical requests return idempotent replay rather than IntegrityError
        existing_entry = await session.scalar(
            select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.idempotency_key == cleaned_key)
        )
        if existing_entry is not None:
            if existing_entry.request_hash != req_hash:
                raise ConflictException("Idempotency-Key reused with altered payment payload.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
            return self._to_invoice_public(inv, entries)

        if inv.status in ("void", "paid", "refunded"):
            raise ConflictException(f"Cannot record payment on invoice with status '{inv.status}'.", error_code="INVALID_INVOICE_STATUS")
        if payload.currency_code != inv.currency_code:
            raise ValidationException("Payment currency_code does not match invoice currency.", error_code="CURRENCY_MISMATCH")
        if inv.amount_paid_minor + payload.amount_minor > inv.total_minor:
            raise ValidationException("Payment exceeds remaining invoice balance.", error_code="OVERPAYMENT_NOT_ALLOWED")

        now = datetime.now(UTC)
        entry = SubscriptionLedgerEntry(
            idempotency_key=cleaned_key,
            request_hash=req_hash,
            invoice_id=inv.id,
            subscription_id=sub.id,
            tenant_id=inv.tenant_id,
            entry_type="payment",
            settlement_source="admin_manual",
            amount_minor=payload.amount_minor,
            currency_code=payload.currency_code,
            payment_reference=payload.payment_reference.strip(),
            recorded_by=actor.user_id,
            notes=payload.notes,
        )
        session.add(entry)
        try:
            await session.flush()
        except IntegrityError as exc:
            raise ConflictException("Duplicate payment reference for currency.", error_code="DUPLICATE_PAYMENT_REFERENCE") from exc

        inv.amount_paid_minor += payload.amount_minor
        if inv.amount_paid_minor == inv.total_minor:
            inv.status = "paid"
            inv.paid_at = now
        else:
            inv.status = "partially_paid"

        if sub.status in ("trialing", "past_due", "grace_period"):
            overdue_count = int(
                (
                    await session.scalar(
                        select(func.count(SubscriptionInvoice.id)).where(
                            SubscriptionInvoice.subscription_id == sub.id,
                            SubscriptionInvoice.status.in_(("open", "partially_paid")),
                            SubscriptionInvoice.due_at < now,
                            SubscriptionInvoice.id != inv.id,
                        )
                    )
                )
                or 0
            )
            if overdue_count == 0 and inv.status == "paid":
                sub.status = "active"
                sub.grace_ends_at = None

        await self._write_audit(
            session,
            actor=actor,
            action="platform.invoice.payment_recorded",
            resource_type="subscription_invoice",
            resource_id=str(inv.id),
            target_tenant_id=inv.tenant_id,
            after_state={"amount_minor": payload.amount_minor, "status": inv.status, "settlement_source": "admin_manual"},
        )
        session.add(
            build_outbox_record(
                PlatformOutboxEvent,
                event_name="platform.invoice.settled.v1",
                tenant_id=inv.tenant_id,
                correlation_id=actor.correlation_id,
                payload={"invoice_id": str(inv.id), "tenant_id": str(inv.tenant_id), "status": inv.status, "amount_paid_minor": inv.amount_paid_minor},
            )
        )
        await session.flush()
        entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
        return self._to_invoice_public(inv, entries)

    async def record_invoice_refund(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        invoice_id: UUID,
        payload: InvoiceRefundRequest,
        idempotency_key: str | None,
    ) -> InvoicePublic:
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationException("Idempotency-Key header is required.", error_code="IDEMPOTENCY_KEY_REQUIRED")
        cleaned_key = idempotency_key.strip()[:128]
        req_hash = _sha256_canonical({"invoice_id": str(invoice_id), "op": "refund", **payload.model_dump(mode="json")})

        existing_entry = await session.scalar(
            select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.idempotency_key == cleaned_key)
        )
        if existing_entry is not None:
            if existing_entry.request_hash != req_hash:
                raise ConflictException("Idempotency-Key reused with altered refund payload.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            inv = await session.get(SubscriptionInvoice, existing_entry.invoice_id)
            assert inv is not None
            entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
            return self._to_invoice_public(inv, entries)

        inv_peek = await session.get(SubscriptionInvoice, invoice_id)
        if inv_peek is None:
            raise NotFoundException("Invoice not found.")
        sub = await session.scalar(
            select(HospitalSubscription).where(HospitalSubscription.id == inv_peek.subscription_id).with_for_update()
        )
        inv = await session.scalar(select(SubscriptionInvoice).where(SubscriptionInvoice.id == invoice_id).with_for_update().execution_options(populate_existing=True))
        assert sub is not None and inv is not None

        existing_entry = await session.scalar(
            select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.idempotency_key == cleaned_key)
        )
        if existing_entry is not None:
            if existing_entry.request_hash != req_hash:
                raise ConflictException("Idempotency-Key reused with altered refund payload.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
            return self._to_invoice_public(inv, entries)

        if payload.currency_code != inv.currency_code:
            raise ValidationException("Refund currency_code does not match invoice currency.", error_code="CURRENCY_MISMATCH")

        target_payment = await session.scalar(
            select(SubscriptionLedgerEntry).where(
                SubscriptionLedgerEntry.id == payload.target_ledger_entry_id,
                SubscriptionLedgerEntry.invoice_id == inv.id,
                SubscriptionLedgerEntry.entry_type == "payment",
            )
        )
        if target_payment is None:
            raise NotFoundException("Target payment ledger entry not found on this invoice.")

        already_refunded = int(
            (
                await session.scalar(
                    select(func.coalesce(func.sum(SubscriptionLedgerEntry.amount_minor), 0)).where(
                        SubscriptionLedgerEntry.target_ledger_entry_id == target_payment.id,
                        SubscriptionLedgerEntry.entry_type == "refund_adjustment",
                    )
                )
            )
            or 0
        )
        if already_refunded + payload.amount_minor > target_payment.amount_minor or payload.amount_minor > inv.amount_paid_minor:
            raise ValidationException("Refund amount exceeds refundable payment balance.", error_code="REFUND_EXCEEDS_PAYMENT")

        session.add(
            SubscriptionLedgerEntry(
                idempotency_key=cleaned_key,
                request_hash=req_hash,
                invoice_id=inv.id,
                subscription_id=sub.id,
                target_ledger_entry_id=target_payment.id,
                tenant_id=inv.tenant_id,
                entry_type="refund_adjustment",
                settlement_source="admin_manual",
                amount_minor=payload.amount_minor,
                currency_code=payload.currency_code,
                recorded_by=actor.user_id,
                notes=payload.reason,
            )
        )
        inv.amount_paid_minor -= payload.amount_minor
        inv.status = "refunded" if inv.amount_paid_minor == 0 else "partially_refunded"
        await self._write_audit(
            session,
            actor=actor,
            action="platform.invoice.refund_recorded",
            resource_type="subscription_invoice",
            resource_id=str(inv.id),
            target_tenant_id=inv.tenant_id,
            after_state={"refund_minor": payload.amount_minor, "status": inv.status},
        )
        await session.flush()
        entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
        return self._to_invoice_public(inv, entries)

    async def apply_invoice_credit(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        invoice_id: UUID,
        payload: InvoiceCreditRequest,
        idempotency_key: str | None,
    ) -> InvoicePublic:
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationException("Idempotency-Key header is required.", error_code="IDEMPOTENCY_KEY_REQUIRED")
        cleaned_key = idempotency_key.strip()[:128]
        req_hash = _sha256_canonical({"invoice_id": str(invoice_id), "op": "credit", **payload.model_dump(mode="json")})

        existing_entry = await session.scalar(
            select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.idempotency_key == cleaned_key)
        )
        if existing_entry is not None:
            if existing_entry.request_hash != req_hash:
                raise ConflictException("Idempotency-Key conflict on credit adjustment.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            inv = await session.get(SubscriptionInvoice, existing_entry.invoice_id)
            assert inv is not None
            entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
            return self._to_invoice_public(inv, entries)

        inv_peek = await session.get(SubscriptionInvoice, invoice_id)
        if inv_peek is None:
            raise NotFoundException("Invoice not found.")
        sub = await session.scalar(
            select(HospitalSubscription).where(HospitalSubscription.id == inv_peek.subscription_id).with_for_update()
        )
        inv = await session.scalar(select(SubscriptionInvoice).where(SubscriptionInvoice.id == invoice_id).with_for_update().execution_options(populate_existing=True))
        assert sub is not None and inv is not None

        existing_entry = await session.scalar(
            select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.idempotency_key == cleaned_key)
        )
        if existing_entry is not None:
            if existing_entry.request_hash != req_hash:
                raise ConflictException("Idempotency-Key conflict on credit adjustment.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
            return self._to_invoice_public(inv, entries)

        if inv.status in ("void", "paid", "refunded"):
            raise ConflictException(f"Cannot apply credit on invoice with status '{inv.status}'.", error_code="INVALID_INVOICE_STATUS")
        if payload.currency_code != inv.currency_code:
            raise ValidationException("Credit currency_code does not match invoice currency.", error_code="CURRENCY_MISMATCH")
        if inv.amount_paid_minor + payload.amount_minor > inv.total_minor:
            raise ValidationException("Credit exceeds remaining invoice balance.", error_code="OVERPAYMENT_NOT_ALLOWED")

        now = datetime.now(UTC)
        session.add(
            SubscriptionLedgerEntry(
                idempotency_key=cleaned_key,
                request_hash=req_hash,
                invoice_id=inv.id,
                subscription_id=sub.id,
                tenant_id=inv.tenant_id,
                entry_type="credit_adjustment",
                settlement_source="admin_manual",
                amount_minor=payload.amount_minor,
                currency_code=payload.currency_code,
                recorded_by=actor.user_id,
                notes=payload.reason,
            )
        )
        inv.amount_paid_minor += payload.amount_minor
        if inv.amount_paid_minor == inv.total_minor:
            inv.status = "paid"
            inv.paid_at = now
        else:
            inv.status = "partially_paid"

        await self._write_audit(
            session,
            actor=actor,
            action="platform.invoice.credit_applied",
            resource_type="subscription_invoice",
            resource_id=str(inv.id),
            target_tenant_id=inv.tenant_id,
            after_state={"credit_minor": payload.amount_minor, "status": inv.status},
        )
        await session.flush()
        entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
        return self._to_invoice_public(inv, entries)

    async def void_invoice(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        invoice_id: UUID,
        payload: InvoiceVoidRequest,
        idempotency_key: str | None,
    ) -> InvoicePublic:
        if not idempotency_key or not idempotency_key.strip():
            raise ValidationException("Idempotency-Key header is required.", error_code="IDEMPOTENCY_KEY_REQUIRED")
        cleaned_key = idempotency_key.strip()[:128]
        req_hash = _sha256_canonical({"invoice_id": str(invoice_id), "op": "void", **payload.model_dump(mode="json")})

        existing = await session.scalar(
            select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.idempotency_key == cleaned_key)
        )
        if existing is not None:
            if existing.request_hash != req_hash:
                raise ConflictException("Idempotency-Key conflict on void.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            inv = await session.get(SubscriptionInvoice, existing.invoice_id)
            assert inv is not None
            entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
            return self._to_invoice_public(inv, entries)

        inv = await session.scalar(select(SubscriptionInvoice).where(SubscriptionInvoice.id == invoice_id).with_for_update())
        if inv is None:
            raise NotFoundException("Invoice not found.")
        existing = await session.scalar(
            select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.idempotency_key == cleaned_key)
        )
        if existing is not None:
            if existing.request_hash != req_hash:
                raise ConflictException("Idempotency-Key conflict on void.", error_code="IDEMPOTENCY_KEY_CONFLICT")
            entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
            return self._to_invoice_public(inv, entries)
        if inv.amount_paid_minor > 0 or inv.status in ("paid", "partially_paid", "void", "refunded"):
            raise ConflictException("Cannot void an invoice that has payments or is already terminal.", error_code="INVOICE_VOID_FORBIDDEN")

        inv.status = "void"
        if inv.total_minor > 0:
            session.add(
                SubscriptionLedgerEntry(
                    idempotency_key=cleaned_key,
                    request_hash=req_hash,
                    invoice_id=inv.id,
                    subscription_id=inv.subscription_id,
                    tenant_id=inv.tenant_id,
                    entry_type="void_reversal",
                    settlement_source="admin_manual",
                    amount_minor=inv.total_minor,
                    currency_code=inv.currency_code,
                    recorded_by=actor.user_id,
                    notes=payload.reason,
                )
            )
        await self._write_audit(
            session,
            actor=actor,
            action="platform.invoice.voided",
            resource_type="subscription_invoice",
            resource_id=str(inv.id),
            target_tenant_id=inv.tenant_id,
            after_state={"status": "void", "reason": payload.reason},
        )
        await session.flush()
        entries = list((await session.scalars(select(SubscriptionLedgerEntry).where(SubscriptionLedgerEntry.invoice_id == inv.id))).all())
        return self._to_invoice_public(inv, entries)

    # ------------------------------------------------------------------
    # FR-F: Feature Flags, Entitlement Precedence & Version-Fenced Cache
    # ------------------------------------------------------------------

    async def list_feature_flags(self, session: AsyncSession) -> list[FeatureFlagPublic]:
        rows = list((await session.scalars(select(FeatureFlag).order_by(FeatureFlag.key.asc()))).all())
        return [self._to_flag_public(r) for r in rows]

    async def create_feature_flag(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        payload: FeatureFlagCreateRequest,
    ) -> FeatureFlagPublic:
        if await session.scalar(select(FeatureFlag).where(FeatureFlag.key == payload.key)) is not None:
            raise ConflictException("Feature flag key already exists.", error_code="FLAG_ALREADY_EXISTS")
        redis = self._require_redis()
        flag = FeatureFlag(
            key=payload.key,
            name=payload.name.strip(),
            description=payload.description.strip(),
            default_enabled=payload.default_enabled,
            kill_switch_active=payload.kill_switch_active,
            rollout_percentage=payload.rollout_percentage,
            owner_service=payload.owner_service.strip().lower(),
        )
        session.add(flag)
        await session.flush()
        await self._write_audit(
            session,
            actor=actor,
            action="platform.feature_flag.created",
            resource_type="feature_flag",
            resource_id=flag.key,
            after_state={"kill_switch_active": flag.kill_switch_active, "default_enabled": flag.default_enabled},
        )
        try:
            await redis.set(
                killswitch_key(flag.key),
                "1" if flag.kill_switch_active else "0",
                ex=self._settings.PLATFORM_ENTITLEMENT_CACHE_TTL_SECONDS,
            )
        except (RedisError, OSError, TimeoutError) as exc:
            raise ServiceUnavailableException("Failed writing feature kill-switch state.", error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE") from exc
        return self._to_flag_public(flag)

    async def update_feature_flag(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        flag_key: str,
        payload: FeatureFlagUpdateRequest,
    ) -> FeatureFlagPublic:
        flag = await session.scalar(
            select(FeatureFlag).where(FeatureFlag.key == flag_key.strip().lower()).with_for_update()
        )
        if flag is None:
            raise NotFoundException("Feature flag not found.")
        redis = self._require_redis()

        before = {"default_enabled": flag.default_enabled, "kill_switch_active": flag.kill_switch_active, "is_active": flag.is_active}
        if payload.default_enabled is not None:
            flag.default_enabled = payload.default_enabled
        if payload.kill_switch_active is not None:
            flag.kill_switch_active = payload.kill_switch_active
        if payload.rollout_percentage is not None:
            flag.rollout_percentage = payload.rollout_percentage
        if payload.is_active is not None:
            flag.is_active = payload.is_active
        flag.version += 1

        dirs = list((await session.scalars(select(HospitalDirectory).with_for_update())).all())
        for d in dirs:
            d.entitlement_version += 1

        await self._write_audit(
            session,
            actor=actor,
            action="platform.feature_flag.updated",
            resource_type="feature_flag",
            resource_id=flag.key,
            before_state=before,
            after_state={"default_enabled": flag.default_enabled, "kill_switch_active": flag.kill_switch_active, "reason": payload.reason},
        )
        session.add(
            build_outbox_record(
                PlatformOutboxEvent,
                event_name="platform.entitlements.updated.v1",
                correlation_id=actor.correlation_id,
                payload={"flag_key": flag.key, "kill_switch_active": flag.kill_switch_active},
            )
        )
        await session.flush()
        try:
            await redis.set(
                killswitch_key(flag.key),
                "1" if (flag.kill_switch_active or not flag.is_active) else "0",
                ex=self._settings.PLATFORM_ENTITLEMENT_CACHE_TTL_SECONDS,
            )
            for d in dirs:
                await redis.set(
                    entitlement_version_key(d.tenant_id),
                    f"v:{d.entitlement_version}",
                    ex=self._settings.PLATFORM_ENTITLEMENT_CACHE_TTL_SECONDS,
                )
        except (RedisError, OSError, TimeoutError) as exc:
            raise ServiceUnavailableException("Failed updating kill-switch/entitlement Redis fence.", error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE") from exc
        return self._to_flag_public(flag)

    async def set_tenant_feature_override(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        tenant_id: UUID,
        flag_key: str,
        payload: TenantEntitlementOverrideRequest,
    ) -> EntitlementItem:
        flag = await session.scalar(select(FeatureFlag).where(FeatureFlag.key == flag_key.strip().lower()))
        if flag is None:
            raise NotFoundException("Feature flag not found.")
        hdir = await session.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == tenant_id))
        if hdir is None:
            raise NotFoundException("Hospital directory entry not found.", error_code="TENANT_NOT_FOUND")

        ov = await session.scalar(
            select(TenantFeatureOverride)
            .where(TenantFeatureOverride.tenant_id == tenant_id, TenantFeatureOverride.flag_id == flag.id)
            .with_for_update()
        )
        if ov is None:
            ov = TenantFeatureOverride(
                tenant_id=tenant_id,
                flag_id=flag.id,
                enabled=payload.enabled,
                quota_override=payload.quota_override,
                reason=payload.reason,
                expires_at=payload.expires_at,
                granted_by=actor.user_id,
            )
            session.add(ov)
        else:
            ov.enabled = payload.enabled
            ov.quota_override = payload.quota_override
            ov.reason = payload.reason
            ov.expires_at = payload.expires_at
            ov.granted_by = actor.user_id
        await session.flush()
        await self._write_audit(
            session,
            actor=actor,
            action="platform.entitlement.override_set",
            resource_type="tenant_feature_override",
            resource_id=f"{tenant_id}:{flag.key}",
            target_tenant_id=tenant_id,
            after_state={"enabled": payload.enabled, "reason": payload.reason},
        )
        session.add(
            build_outbox_record(
                PlatformOutboxEvent,
                event_name="platform.entitlements.updated.v1",
                tenant_id=tenant_id,
                correlation_id=actor.correlation_id,
                payload={"tenant_id": str(tenant_id), "flag_key": flag.key, "enabled": payload.enabled},
            )
        )
        await session.flush()
        await self._bump_entitlement_cache_fence(session, tenant_id=tenant_id)
        return EntitlementItem(feature_key=flag.key, enabled=payload.enabled, quota_limit=payload.quota_override, reason="TENANT_OVERRIDE")

    async def evaluate_tenant_entitlements_internal(
        self,
        session: AsyncSession,
        *,
        tenant_id: UUID,
    ) -> TenantEntitlementBundle:
        """Authoritatively compute tenant entitlements per strict 5-step precedence & cache fenced."""
        redis = self._require_redis()
        hdir = await session.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == tenant_id))
        if hdir is None:
            raise NotFoundException("Hospital directory entry not found.", error_code="TENANT_NOT_FOUND")

        sub = await session.scalar(
            select(HospitalSubscription).where(
                HospitalSubscription.tenant_id == tenant_id,
                HospitalSubscription.status.notin_(("cancelled", "expired")),
            )
        )
        plan_ents: dict[str, PlanEntitlement] = {}
        if sub is not None:
            rows = list((await session.scalars(select(PlanEntitlement).where(PlanEntitlement.plan_id == sub.plan_id))).all())
            plan_ents = {r.feature_key: r for r in rows}

        now = datetime.now(UTC)
        overrides = list((await session.scalars(select(TenantFeatureOverride).where(TenantFeatureOverride.tenant_id == tenant_id))).all())
        active_ov: dict[UUID, TenantFeatureOverride] = {}
        earliest_exp_s = self._settings.PLATFORM_ENTITLEMENT_CACHE_TTL_SECONDS
        for ov in overrides:
            if ov.expires_at is None or ov.expires_at > now:
                active_ov[ov.flag_id] = ov
                if ov.expires_at is not None:
                    rem = int((ov.expires_at - now).total_seconds())
                    earliest_exp_s = min(earliest_exp_s, rem)

        flags = list((await session.scalars(select(FeatureFlag))).all())
        tenant_inactive = hdir.lifecycle_status in ("suspended", "archived") or (sub is not None and sub.status == "suspended")
        resolved: dict[str, EntitlementItem] = {}

        for flag in flags:
            if not flag.is_active or flag.kill_switch_active:
                resolved[flag.key] = EntitlementItem(feature_key=flag.key, enabled=False, reason="KILL_SWITCH_ACTIVE")
            elif tenant_inactive:
                resolved[flag.key] = EntitlementItem(feature_key=flag.key, enabled=False, reason="TENANT_INACTIVE")
            elif flag.id in active_ov:
                ov_row = active_ov[flag.id]
                resolved[flag.key] = EntitlementItem(
                    feature_key=flag.key,
                    enabled=ov_row.enabled,
                    quota_limit=ov_row.quota_override,
                    reason="TENANT_OVERRIDE",
                )
            elif flag.key in plan_ents:
                pe = plan_ents[flag.key]
                resolved[flag.key] = EntitlementItem(
                    feature_key=flag.key,
                    enabled=pe.enabled,
                    quota_limit=pe.quota_limit,
                    reason="PLAN_ENTITLEMENT",
                )
            elif flag.rollout_percentage < 100 and flag.default_enabled:
                bucket = int(hashlib.sha256(f"{tenant_id}:{flag.key}".encode("utf-8")).hexdigest()[:8], 16) % 100
                resolved[flag.key] = EntitlementItem(
                    feature_key=flag.key,
                    enabled=bucket < flag.rollout_percentage,
                    reason="GLOBAL_ROLLOUT",
                )
            else:
                resolved[flag.key] = EntitlementItem(
                    feature_key=flag.key,
                    enabled=flag.default_enabled,
                    reason="GLOBAL_DEFAULT",
                )

        bundle = TenantEntitlementBundle(
            tenant_id=tenant_id,
            entitlement_version=int(hdir.entitlement_version),
            entitlements=resolved,
        )
        try:
            pipe = redis.pipeline(transaction=True)
            pipe.set(
                entitlement_version_key(tenant_id),
                f"v:{bundle.entitlement_version}",
                ex=self._settings.PLATFORM_ENTITLEMENT_CACHE_TTL_SECONDS,
            )
            if earliest_exp_s > 2:
                pipe.set(
                    entitlement_bundle_key(tenant_id, bundle.entitlement_version),
                    bundle.model_dump_json(),
                    ex=earliest_exp_s,
                )
            await pipe.execute()
        except (RedisError, OSError, TimeoutError) as exc:
            raise ServiceUnavailableException("Failed caching versioned entitlement bundle.", error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE") from exc
        return bundle

    # ------------------------------------------------------------------
    # FR-G, FR-H, FR-I: Quotas, Usage, Analytics & Audit Logs
    # ------------------------------------------------------------------

    async def get_hospital_usage(self, session: AsyncSession, *, tenant_id: UUID) -> list[UsageCounterPublic]:
        rows = list(
            (
                await session.scalars(
                    select(TenantUsageCounter)
                    .where(TenantUsageCounter.tenant_id == tenant_id)
                    .order_by(TenantUsageCounter.metric_key.asc())
                )
            ).all()
        )
        return [self._to_usage_public(r) for r in rows]

    async def override_hospital_quotas(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        tenant_id: UUID,
        payload: QuotaOverrideRequest,
    ) -> HospitalDirectoryPublic:
        sub = await session.scalar(
            select(HospitalSubscription)
            .where(HospitalSubscription.tenant_id == tenant_id, HospitalSubscription.status.notin_(("cancelled", "expired")))
            .with_for_update()
        )
        hdir = await session.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == tenant_id).with_for_update())
        if sub is None or hdir is None:
            raise NotFoundException("Active hospital subscription/directory not found.")

        await self._call_internal_service(
            "PATCH",
            target_service="tenant",
            base_url=self._settings.TENANT_SERVICE_URL,
            path=f"/internal/v1/tenant/hospitals/{tenant_id}/limits",
            json_body={
                "max_branches": payload.max_branches,
                "max_users": payload.max_users,
                "reason": payload.reason,
            },
            correlation_id=actor.correlation_id,
        )
        if payload.max_branches is not None:
            sub.custom_max_branches = payload.max_branches
            hdir.max_branches = payload.max_branches
        if payload.max_users is not None:
            sub.custom_max_users = payload.max_users
            hdir.max_users = payload.max_users
        sub.version += 1

        await self._write_audit(
            session,
            actor=actor,
            action="platform.quota.overridden",
            resource_type="tenant_usage_counter",
            resource_id=str(tenant_id),
            target_tenant_id=tenant_id,
            after_state={"max_branches": hdir.max_branches, "max_users": hdir.max_users, "reason": payload.reason},
        )
        session.add(
            build_outbox_record(
                PlatformOutboxEvent,
                event_name="platform.subscription.limits_updated.v1",
                tenant_id=tenant_id,
                correlation_id=actor.correlation_id,
                payload={"tenant_id": str(tenant_id), "max_branches": hdir.max_branches, "max_users": hdir.max_users},
            )
        )
        await session.flush()
        await session.refresh(hdir)
        return self._to_directory_public(hdir)

    async def reconcile_hospital_usage(
        self,
        session: AsyncSession,
        *,
        actor: ActorContext,
        tenant_id: UUID,
    ) -> list[UsageCounterPublic]:
        usage = await self._call_internal_service(
            "GET",
            target_service="tenant",
            base_url=self._settings.TENANT_SERVICE_URL,
            path=f"/internal/v1/tenant/hospitals/{tenant_id}/usage",
            correlation_id=actor.correlation_id,
        )
        now = datetime.now(UTC)
        for mkey, val, lim in (
            ("branches_active", int(usage["branches_active"]), int(usage["max_branches"])),
            ("users_active", int(usage["memberships_active"]), int(usage["max_users"])),
        ):
            counter = await session.scalar(
                select(TenantUsageCounter)
                .where(
                    TenantUsageCounter.tenant_id == tenant_id,
                    TenantUsageCounter.metric_key == mkey,
                    TenantUsageCounter.period_key == "current",
                )
                .with_for_update()
            )
            if counter is None:
                counter = TenantUsageCounter(tenant_id=tenant_id, metric_key=mkey, period_key="current")
                session.add(counter)
            counter.current_value = val
            counter.quota_limit = lim
            counter.reconciled_at = now
            await self._check_quota_threshold(session, counter, correlation_id=actor.correlation_id)
        await self._write_audit(
            session,
            actor=actor,
            action="platform.usage.reconciled",
            resource_type="tenant_usage_counter",
            resource_id=str(tenant_id),
            target_tenant_id=tenant_id,
        )
        return await self.get_hospital_usage(session, tenant_id=tenant_id)

    async def report_usage_internal(self, session: AsyncSession, *, payload: InternalUsageReportRequest) -> UsageCounterPublic:
        counter = await session.scalar(
            select(TenantUsageCounter)
            .where(
                TenantUsageCounter.tenant_id == payload.tenant_id,
                TenantUsageCounter.metric_key == payload.metric_key,
                TenantUsageCounter.period_key == payload.period_key,
            )
            .with_for_update()
        )
        if counter is None:
            counter = TenantUsageCounter(tenant_id=payload.tenant_id, metric_key=payload.metric_key, period_key=payload.period_key, current_value=0)
            session.add(counter)
        if payload.absolute_value is not None:
            counter.current_value = payload.absolute_value
        elif payload.delta is not None:
            counter.current_value = max(0, int(counter.current_value) + payload.delta)
        counter.reconciled_at = datetime.now(UTC)
        await self._check_quota_threshold(session, counter, correlation_id=get_correlation_id() or None)
        await session.flush()
        return self._to_usage_public(counter)

    async def _check_quota_threshold(self, session: AsyncSession, counter: TenantUsageCounter, *, correlation_id: str | None) -> None:
        if not counter.quota_limit or counter.quota_limit <= 0:
            return
        pct = int((counter.current_value * 100) // counter.quota_limit)
        for threshold in (100, 95, 80):
            if pct >= threshold and counter.last_warned_pct < threshold:
                counter.last_warned_pct = threshold
                session.add(
                    build_outbox_record(
                        PlatformOutboxEvent,
                        event_name="platform.quota.threshold_crossed.v1",
                        tenant_id=counter.tenant_id,
                        correlation_id=correlation_id,
                        payload={
                            "tenant_id": str(counter.tenant_id),
                            "metric_key": counter.metric_key,
                            "threshold_pct": threshold,
                            "current_value": counter.current_value,
                            "quota_limit": counter.quota_limit,
                        },
                    )
                )
                break

    async def get_analytics_overview(self, session: AsyncSession) -> AnalyticsOverviewPublic:
        hdirs = list((await session.scalars(select(HospitalDirectory))).all())
        by_status: dict[str, int] = {}
        archived_ids: set[UUID] = set()
        for h in hdirs:
            by_status[h.lifecycle_status] = by_status.get(h.lifecycle_status, 0) + 1
            if h.lifecycle_status == "archived":
                archived_ids.add(h.tenant_id)

        subs = list((await session.scalars(select(HospitalSubscription))).all())
        mrr: dict[str, int] = {}
        trials_total = 0
        trials_converted = 0
        churned = 0
        for s in subs:
            if s.trial_ends_at is not None:
                trials_total += 1
                if s.status in ("active", "past_due", "grace_period"):
                    trials_converted += 1
            if s.status in ("cancelled", "expired") or s.tenant_id in archived_ids:
                churned += 1
                continue
            if s.status not in ("active", "past_due", "grace_period"):
                continue
            if s.billing_cycle == "monthly":
                mrr_i = int(s.contracted_price_minor)
            elif s.billing_cycle == "annual":
                mrr_i = int(s.contracted_price_minor) // 12
            else:
                days = max(1, (s.current_period_end - s.current_period_start).days or 30)
                mrr_i = int((Decimal(s.contracted_price_minor) * Decimal(30) / Decimal(days)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
            mrr[s.currency_code] = mrr.get(s.currency_code, 0) + mrr_i

        arr = {curr: val * 12 for curr, val in mrr.items()}
        entries = list(
            (
                await session.scalars(
                    select(SubscriptionLedgerEntry).where(
                        SubscriptionLedgerEntry.entry_type.in_(("payment", "refund_adjustment"))
                    )
                )
            ).all()
        )
        collected: dict[str, int] = {}
        for e in entries:
            delta = int(e.amount_minor) if e.entry_type == "payment" else -int(e.amount_minor)
            collected[e.currency_code] = collected.get(e.currency_code, 0) + delta

        return AnalyticsOverviewPublic(
            hospitals_by_status=by_status,
            mrr_by_currency=mrr,
            arr_by_currency=arr,
            collected_revenue_by_currency=collected,
            trial_conversion_rate=(round(trials_converted / trials_total, 4) if trials_total else None),
            logo_churn_rate=(round(churned / len(subs), 4) if subs else None),
        )

    async def list_audit_logs(
        self,
        session: AsyncSession,
        *,
        limit: int = 50,
        target_tenant_id: UUID | None = None,
    ) -> list[PlatformAuditLogPublic]:
        stmt = select(PlatformAuditLog)
        if target_tenant_id is not None:
            stmt = stmt.where(PlatformAuditLog.target_tenant_id == target_tenant_id)
        rows = list((await session.scalars(stmt.order_by(PlatformAuditLog.created_at.desc()).limit(limit))).all())
        return [
            PlatformAuditLogPublic(
                id=r.id,
                correlation_id=r.correlation_id,
                actor_user_id=r.actor_user_id,
                actor_session_id=r.actor_session_id,
                actor_service=r.actor_service,
                action=r.action,
                resource_type=r.resource_type,
                resource_id=r.resource_id,
                target_tenant_id=r.target_tenant_id,
                outcome=r.outcome,
                before_state=r.before_state,
                after_state=r.after_state,
                created_at=r.created_at,
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Event Consumers (Internal Role)
    # ------------------------------------------------------------------

    async def handle_domain_event(self, session: AsyncSession, *, envelope: EventEnvelope) -> None:
        if await session.get(PlatformProcessedEvent, envelope.event_id) is not None:
            return

        payload = envelope.payload
        if envelope.event_name == "auth.user.status_changed.v1":
            raw_uid = payload.get("user_id")
            new_st = str(payload.get("new_status", ""))
            if raw_uid and new_st in ("suspended", "locked", "deactivated"):
                op_row = await session.scalar(
                    select(PlatformOperator).where(
                        PlatformOperator.auth_user_id == UUID(str(raw_uid)),
                        PlatformOperator.deleted_at.is_(None),
                    ).with_for_update()
                )
                if op_row is not None and op_row.status == "active":
                    op_row.status = "suspended"
                    op_row.suspended_reason = f"auth_status:{new_st}"
                    op_row.suspended_at = datetime.now(UTC)

        elif envelope.event_name == "tenant.hospital.lifecycle_changed.v1":
            raw_tid = payload.get("tenant_id")
            new_st = str(payload.get("new_status", ""))
            incoming_lver = int(payload.get("lifecycle_version") or 0)
            if raw_tid and new_st:
                tid = UUID(str(raw_tid))
                hdir = await session.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == tid).with_for_update())
                if hdir is not None and incoming_lver > hdir.source_lifecycle_version:
                    hdir.lifecycle_status = new_st
                    hdir.source_lifecycle_version = incoming_lver
                    hdir.last_event_at = envelope.timestamp
                    if self._redis is not None and self._redis.enabled:
                        client = self._require_redis()
                        hdir.entitlement_version += 1
                        await client.set(
                            entitlement_version_key(tid),
                            f"v:{hdir.entitlement_version}",
                            ex=self._settings.PLATFORM_ENTITLEMENT_CACHE_TTL_SECONDS,
                        )

        elif envelope.event_name == "authorization.rollout.updated.v1":
            raw_tid = payload.get("tenant_id")
            new_mode = str(payload.get("enforcement_mode", ""))
            incoming_rver = int(payload.get("rollout_version") or 0)
            if raw_tid and new_mode:
                hdir = await session.scalar(
                    select(HospitalDirectory).where(HospitalDirectory.tenant_id == UUID(str(raw_tid))).with_for_update()
                )
                if hdir is not None and incoming_rver > hdir.authz_rollout_version:
                    hdir.authz_enforcement_mode = new_mode
                    hdir.authz_rollout_version = incoming_rver

        session.add(PlatformProcessedEvent(event_id=envelope.event_id, event_name=envelope.event_name))
        await session.flush()

    # ------------------------------------------------------------------
    # Serializers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_operator_public(r: PlatformOperator) -> OperatorPublic:
        return OperatorPublic(
            id=r.id,
            auth_user_id=r.auth_user_id,
            work_email_snapshot=r.work_email_snapshot,
            display_name=r.display_name,
            operator_category=r.operator_category,
            status=r.status,
            mfa_required=r.mfa_required,
            notes=r.notes,
            invited_by=r.invited_by,
            suspended_by=r.suspended_by,
            suspended_reason=r.suspended_reason,
            created_at=r.created_at,
        )

    @staticmethod
    def _to_setting_public(r: PlatformSetting) -> SettingPublic:
        return SettingPublic(
            id=r.id,
            key=r.key,
            category=r.category,
            value_type=r.value_type,
            value_json=r.value_json,
            description=r.description,
            is_public=r.is_public,
            is_runtime_mutable=r.is_runtime_mutable,
            version=r.version,
            updated_by=r.updated_by,
            updated_at=r.updated_at,
        )

    @staticmethod
    def _to_workflow_public(r: OnboardingWorkflow) -> OnboardingWorkflowPublic:
        return OnboardingWorkflowPublic(
            id=r.id,
            idempotency_key=r.idempotency_key,
            hospital_code=r.hospital_code,
            status=r.status,
            current_step=r.current_step,
            completed_steps=list(r.completed_steps or []),
            auth_user_id=r.auth_user_id,
            tenant_id=r.tenant_id,
            primary_branch_id=r.primary_branch_id,
            subscription_id=r.subscription_id,
            failure_code=r.failure_code,
            failure_detail=r.failure_detail,
            retry_count=r.retry_count,
            response_snapshot=r.response_snapshot,
            created_at=r.created_at,
            updated_at=r.updated_at,
        )

    @staticmethod
    def _to_directory_public(r: HospitalDirectory) -> HospitalDirectoryPublic:
        return HospitalDirectoryPublic(
            tenant_id=r.tenant_id,
            code=r.code,
            name=r.name,
            country_code=r.country_code,
            lifecycle_status=r.lifecycle_status,
            source_lifecycle_version=r.source_lifecycle_version,
            entitlement_version=r.entitlement_version,
            authz_enforcement_mode=r.authz_enforcement_mode,
            subscription_tier=r.subscription_tier,
            max_branches=r.max_branches,
            max_users=r.max_users,
            license_expires_at=r.license_expires_at,
            primary_branch_id=r.primary_branch_id,
            updated_at=r.updated_at,
        )

    @staticmethod
    def _to_plan_public(p: SubscriptionPlan, ents: list[PlanEntitlement]) -> PlanPublic:
        return PlanPublic(
            id=p.id,
            code=p.code,
            name=p.name,
            description=p.description,
            tier_rank=p.tier_rank,
            monthly_price_minor=p.monthly_price_minor,
            annual_price_minor=p.annual_price_minor,
            currency_code=p.currency_code,
            default_max_branches=p.default_max_branches,
            default_max_users=p.default_max_users,
            default_storage_gb=p.default_storage_gb,
            default_api_quota_monthly=p.default_api_quota_monthly,
            trial_days=p.trial_days,
            is_active=p.is_active,
            is_public=p.is_public,
            entitlements=[
                PlanEntitlementInput(feature_key=e.feature_key, enabled=e.enabled, quota_limit=e.quota_limit)
                for e in ents
            ],
        )

    @staticmethod
    def _to_subscription_public(s: HospitalSubscription, plan_code: str) -> SubscriptionPublic:
        return SubscriptionPublic(
            id=s.id,
            tenant_id=s.tenant_id,
            plan_id=s.plan_id,
            plan_code=plan_code,
            status=s.status,
            billing_cycle=s.billing_cycle,
            currency_code=s.currency_code,
            contracted_price_minor=s.contracted_price_minor,
            custom_max_branches=s.custom_max_branches,
            custom_max_users=s.custom_max_users,
            trial_ends_at=s.trial_ends_at,
            current_period_start=s.current_period_start,
            current_period_end=s.current_period_end,
            grace_ends_at=s.grace_ends_at,
            pending_plan_id=s.pending_plan_id,
            version=s.version,
        )

    @staticmethod
    def _to_ledger_public(e: SubscriptionLedgerEntry) -> LedgerEntryPublic:
        return LedgerEntryPublic(
            id=e.id,
            invoice_id=e.invoice_id,
            subscription_id=e.subscription_id,
            target_ledger_entry_id=e.target_ledger_entry_id,
            tenant_id=e.tenant_id,
            entry_type=e.entry_type,
            settlement_source=e.settlement_source,
            amount_minor=e.amount_minor,
            currency_code=e.currency_code,
            payment_reference=e.payment_reference,
            recorded_by=e.recorded_by,
            notes=e.notes,
            created_at=e.created_at,
        )

    @classmethod
    def _to_invoice_public(cls, inv: SubscriptionInvoice, entries: list[SubscriptionLedgerEntry]) -> InvoicePublic:
        return InvoicePublic(
            id=inv.id,
            invoice_number=inv.invoice_number,
            subscription_id=inv.subscription_id,
            tenant_id=inv.tenant_id,
            status=inv.status,
            currency_code=inv.currency_code,
            subtotal_minor=inv.subtotal_minor,
            discount_minor=inv.discount_minor,
            tax_minor=inv.tax_minor,
            total_minor=inv.total_minor,
            amount_paid_minor=inv.amount_paid_minor,
            period_start=inv.period_start,
            period_end=inv.period_end,
            due_at=inv.due_at,
            paid_at=inv.paid_at,
            ledger_entries=[cls._to_ledger_public(e) for e in entries],
        )

    @staticmethod
    def _to_flag_public(r: FeatureFlag) -> FeatureFlagPublic:
        return FeatureFlagPublic(
            id=r.id,
            key=r.key,
            name=r.name,
            description=r.description,
            default_enabled=r.default_enabled,
            kill_switch_active=r.kill_switch_active,
            rollout_percentage=r.rollout_percentage,
            owner_service=r.owner_service,
            is_active=r.is_active,
            version=r.version,
        )

    @staticmethod
    def _to_usage_public(r: TenantUsageCounter) -> UsageCounterPublic:
        pct = round((r.current_value * 100.0) / r.quota_limit, 2) if r.quota_limit and r.quota_limit > 0 else None
        return UsageCounterPublic(
            tenant_id=r.tenant_id,
            metric_key=r.metric_key,
            period_key=r.period_key,
            current_value=r.current_value,
            quota_limit=r.quota_limit,
            utilization_pct=pct,
            last_warned_pct=r.last_warned_pct,
            reconciled_at=r.reconciled_at,
        )
