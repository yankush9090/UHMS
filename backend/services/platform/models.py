"""SQLAlchemy 2.0 ORM models for the UHMS Platform Management (`platform`) schema (18 tables)."""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from common.models import TimestampMixin, UUIDPrimaryKeyMixin
from common.outbox import OutboxEventMixin, ProcessedEventMixin
from services.platform.database import Base

_JSONB = JSON().with_variant(JSONB(), "postgresql")


# ---------------------------------------------------------------------------
# Category A: Global Platform Tables
# ---------------------------------------------------------------------------


class PlatformOperator(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Operational directory entry for UHMS Platform operators (no credentials/RBAC)."""

    __tablename__ = "platform_operators"
    __table_args__ = (
        Index(
            "ix_platform_operators_auth_user_active_uq",
            "auth_user_id",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        {"schema": "platform"},
    )

    auth_user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    work_email_snapshot: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    operator_category: Mapped[str] = mapped_column(String(32), nullable=False, default="platform_ops")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active", index=True)
    mfa_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notes: Mapped[str | None] = mapped_column(String(255), nullable=True)
    invited_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    suspended_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    suspended_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), unique=True, nullable=True)
    request_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)


class PlatformSetting(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Typed non-secret global configuration entry with optimistic concurrency."""

    __tablename__ = "platform_settings"
    __table_args__ = ({"schema": "platform"},)

    key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    value_type: Mapped[str] = mapped_column(String(24), nullable=False)
    value_json: Mapped[Any] = mapped_column(_JSONB, nullable=False, default=dict)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    is_public: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_runtime_mutable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)


class PlatformSettingHistory(Base, UUIDPrimaryKeyMixin):
    """Immutable audit history for global setting changes (trigger-protected)."""

    __tablename__ = "platform_setting_history"
    __table_args__ = ({"schema": "platform"},)

    setting_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("platform.platform_settings.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    setting_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    previous_value: Mapped[Any] = mapped_column(_JSONB, nullable=True)
    new_value: Mapped[Any] = mapped_column(_JSONB, nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    changed_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )


class SubscriptionPlan(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """SaaS commercial tier catalog with integer minor-unit pricing and default quotas."""

    __tablename__ = "subscription_plans"
    __table_args__ = (
        CheckConstraint("monthly_price_minor >= 0", name="ck_plans_monthly_nonneg"),
        CheckConstraint("annual_price_minor >= 0", name="ck_plans_annual_nonneg"),
        CheckConstraint("default_max_branches >= 1", name="ck_plans_branches_pos"),
        CheckConstraint("default_max_users >= 1", name="ck_plans_users_pos"),
        CheckConstraint("default_storage_gb >= 1", name="ck_plans_storage_pos"),
        CheckConstraint("default_api_quota_monthly >= 0", name="ck_plans_api_nonneg"),
        CheckConstraint("trial_days >= 0", name="ck_plans_trial_nonneg"),
        {"schema": "platform"},
    )

    code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    tier_rank: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    monthly_price_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    annual_price_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    currency_code: Mapped[str] = mapped_column(String(3), nullable=False, default="INR")
    default_max_branches: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    default_max_users: Mapped[int] = mapped_column(Integer, nullable=False, default=500)
    default_storage_gb: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    default_api_quota_monthly: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1_000_000)
    trial_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_public: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class PlanEntitlement(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Default module/feature entitlement bound to a commercial subscription plan."""

    __tablename__ = "plan_entitlements"
    __table_args__ = (
        UniqueConstraint("plan_id", "feature_key", name="uq_plan_entitlements_plan_feature"),
        {"schema": "platform"},
    )

    plan_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("platform.subscription_plans.id", ondelete="CASCADE"),
        nullable=False,
    )
    feature_key: Mapped[str] = mapped_column(String(128), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    quota_limit: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False, default=dict)


class FeatureFlag(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Global feature flag & emergency kill-switch definition."""

    __tablename__ = "feature_flags"
    __table_args__ = (
        CheckConstraint("rollout_percentage >= 0 AND rollout_percentage <= 100", name="ck_flags_rollout_pct"),
        {"schema": "platform"},
    )

    key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    default_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kill_switch_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rollout_percentage: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    owner_service: Mapped[str] = mapped_column(String(64), nullable=False, default="platform")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class OnboardingWorkflow(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Step-0 pre-committed, idempotent hospital onboarding saga tracker (no passwords stored)."""

    __tablename__ = "onboarding_workflows"
    __table_args__ = ({"schema": "platform"},)

    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hospital_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="initiated", index=True)
    current_step: Mapped[str] = mapped_column(String(32), nullable=False, default="step_1_auth")
    completed_steps: Mapped[list[str]] = mapped_column(_JSONB, nullable=False, default=list)
    auth_user_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    primary_branch_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    subscription_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    failure_detail: Mapped[str | None] = mapped_column(String(500), nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    initiated_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    request_payload_summary: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False, default=dict)
    response_snapshot: Mapped[dict[str, Any] | None] = mapped_column(_JSONB, nullable=True)


# ---------------------------------------------------------------------------
# Category B: Tenant-Attributed Control-Plane Tables
# ---------------------------------------------------------------------------


class HospitalDirectory(Base, TimestampMixin):
    """Event-synced local read projection of hospitals across Tenant and Authorization."""

    __tablename__ = "hospital_directory"
    __table_args__ = (
        CheckConstraint("source_lifecycle_version >= 0", name="ck_hdir_lver_nonneg"),
        CheckConstraint("entitlement_version >= 1", name="ck_hdir_ever_pos"),
        {"schema": "platform"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    country_code: Mapped[str] = mapped_column(String(2), nullable=False, default="IN")
    lifecycle_status: Mapped[str] = mapped_column(String(24), nullable=False, default="active", index=True)
    source_lifecycle_version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    entitlement_version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    authz_enforcement_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="bootstrap_only")
    authz_rollout_version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    subscription_tier: Mapped[str] = mapped_column(String(64), nullable=False, default="standard")
    max_branches: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    max_users: Mapped[int] = mapped_column(Integer, nullable=False, default=500)
    license_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    primary_branch_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class HospitalSubscription(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Authoritative SaaS commercial contract bound to a hospital tenant."""

    __tablename__ = "hospital_subscriptions"
    __table_args__ = (
        Index(
            "ix_hospital_subscriptions_active_tenant_uq",
            "tenant_id",
            unique=True,
            postgresql_where=text("status NOT IN ('cancelled', 'expired')"),
        ),
        CheckConstraint("contracted_price_minor >= 0", name="ck_hsub_price_nonneg"),
        CheckConstraint("version >= 1", name="ck_hsub_version_pos"),
        {"schema": "platform"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    plan_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("platform.subscription_plans.id", ondelete="RESTRICT"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active", index=True)
    billing_cycle: Mapped[str] = mapped_column(String(16), nullable=False, default="monthly")
    currency_code: Mapped[str] = mapped_column(String(3), nullable=False, default="INR")
    contracted_price_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    custom_max_branches: Mapped[int | None] = mapped_column(Integer, nullable=True)
    custom_max_users: Mapped[int | None] = mapped_column(Integer, nullable=True)
    trial_ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    current_period_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    current_period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    grace_ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    auto_renew: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    cancel_at_period_end: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    pending_plan_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class SubscriptionInvoice(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """SaaS administrative invoice with strict minor-unit accounting constraints."""

    __tablename__ = "subscription_invoices"
    __table_args__ = (
        CheckConstraint("subtotal_minor >= 0", name="ck_inv_subtotal_nonneg"),
        CheckConstraint("discount_minor >= 0 AND discount_minor <= subtotal_minor", name="ck_inv_discount_bounds"),
        CheckConstraint("tax_minor >= 0", name="ck_inv_tax_nonneg"),
        CheckConstraint("total_minor = subtotal_minor - discount_minor + tax_minor", name="ck_inv_total_math"),
        CheckConstraint("amount_paid_minor >= 0 AND amount_paid_minor <= total_minor", name="ck_inv_paid_bounds"),
        {"schema": "platform"},
    )

    invoice_number: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    subscription_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("platform.hospital_subscriptions.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    currency_code: Mapped[str] = mapped_column(String(3), nullable=False, default="INR")
    subtotal_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    discount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tax_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    total_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    amount_paid_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    issued_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)


class SubscriptionLedgerEntry(Base, UUIDPrimaryKeyMixin):
    """Immutable append-only financial accounting ledger (trigger-protected)."""

    __tablename__ = "subscription_ledger_entries"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="ck_ledger_amount_pos"),
        Index(
            "ix_ledger_currency_ref_uq",
            "currency_code",
            "payment_reference",
            unique=True,
            postgresql_where=text("payment_reference IS NOT NULL"),
        ),
        {"schema": "platform"},
    )

    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    invoice_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("platform.subscription_invoices.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    subscription_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("platform.hospital_subscriptions.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    target_ledger_entry_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("platform.subscription_ledger_entries.id", ondelete="RESTRICT"),
        nullable=True,
    )
    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    entry_type: Mapped[str] = mapped_column(String(24), nullable=False)
    settlement_source: Mapped[str] = mapped_column(String(32), nullable=False, default="admin_manual")
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency_code: Mapped[str] = mapped_column(String(3), nullable=False)
    payment_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    recorded_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    notes: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )


class TenantFeatureOverride(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Per-hospital commercial/operational feature flag override with optional expiry."""

    __tablename__ = "tenant_feature_overrides"
    __table_args__ = (
        UniqueConstraint("tenant_id", "flag_id", name="uq_tenant_feature_overrides_tenant_flag"),
        {"schema": "platform"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    flag_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("platform.feature_flags.id", ondelete="CASCADE"),
        nullable=False,
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    quota_override: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    granted_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)


class TenantUsageCounter(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Tenant resource usage counters and quota warning state."""

    __tablename__ = "tenant_usage_counters"
    __table_args__ = (
        UniqueConstraint("tenant_id", "metric_key", "period_key", name="uq_usage_tenant_metric_period"),
        CheckConstraint("current_value >= 0", name="ck_usage_nonneg"),
        {"schema": "platform"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    metric_key: Mapped[str] = mapped_column(String(64), nullable=False)
    period_key: Mapped[str] = mapped_column(String(16), nullable=False, default="current")
    current_value: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    quota_limit: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_warned_pct: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reconciled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UsageDailySnapshot(Base, UUIDPrimaryKeyMixin):
    """Daily historical usage snapshot for platform capacity & trend analytics."""

    __tablename__ = "usage_daily_snapshots"
    __table_args__ = (
        UniqueConstraint("snapshot_date", "tenant_id", "metric_key", name="uq_usage_daily_snap"),
        {"schema": "platform"},
    )

    snapshot_date: Mapped[date] = mapped_column(Date, nullable=False)
    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    metric_key: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    quota_limit: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class PlatformAuditLog(Base, UUIDPrimaryKeyMixin):
    """Immutable PHI-free administrative audit log (trigger-protected)."""

    __tablename__ = "platform_audit_logs"
    __table_args__ = ({"schema": "platform"},)

    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    actor_user_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    actor_session_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    actor_service: Mapped[str] = mapped_column(String(64), nullable=False, default="platform")
    action: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False, default="success")
    before_state: Mapped[dict[str, Any] | None] = mapped_column(_JSONB, nullable=True)
    after_state: Mapped[dict[str, Any] | None] = mapped_column(_JSONB, nullable=True)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC), index=True
    )


# ---------------------------------------------------------------------------
# Category C: Worker & Infrastructure Tables
# ---------------------------------------------------------------------------


class PlatformOutboxEvent(Base, OutboxEventMixin):
    """Transactional outbox table owned by the `platform` schema."""

    __tablename__ = "outbox_events"
    __table_args__ = ({"schema": "platform"},)


class PlatformProcessedEvent(Base, ProcessedEventMixin):
    """Consumer idempotency table owned by the `platform` schema."""

    __tablename__ = "processed_events"
    __table_args__ = ({"schema": "platform"},)


class PlatformDlqReplayState(Base):
    """Multi-replica PostgreSQL DLQ replay & quarantine tracking ledger."""

    __tablename__ = "dlq_replay_states"
    __table_args__ = ({"schema": "platform"},)

    queue_name: Mapped[str] = mapped_column(String(160), primary_key=True)
    message_key: Mapped[str] = mapped_column(String(255), primary_key=True)
    replay_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_replayed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    quarantined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    quarantine_reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
    )
