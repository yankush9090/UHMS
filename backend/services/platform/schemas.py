"""Pydantic v2 request and response schemas for UHMS Platform Management (`platform`)."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
_FLAG_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,127}$")
_SETTING_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,127}$")


def _norm_upper(v: str) -> str:
    return v.strip().upper()


def _norm_lower(v: str) -> str:
    return v.strip().lower()


class OperatorCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    display_name: str = Field(min_length=2, max_length=120)
    operator_category: Literal["super_admin", "platform_ops", "billing_admin", "support_readonly"] = "platform_ops"
    password: str | None = Field(default=None, min_length=12, max_length=128)
    notes: str | None = Field(default=None, max_length=255)

    @field_validator("email")
    @classmethod
    def _clean_email(cls, v: EmailStr) -> str:
        return str(v).strip().lower()


class OperatorStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["active", "suspended", "deactivated"]
    reason: str = Field(min_length=5, max_length=255)


class OperatorPublic(BaseModel):
    id: UUID
    auth_user_id: UUID
    work_email_snapshot: str
    display_name: str
    operator_category: str
    status: str
    mfa_required: bool
    notes: str | None = None
    invited_by: UUID | None = None
    suspended_by: UUID | None = None
    suspended_reason: str | None = None
    created_at: datetime


class SettingUpsertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: Literal["onboarding", "security", "billing", "quotas", "maintenance", "localization"]
    value_type: Literal["string", "integer", "boolean", "json_object"]
    value_json: Any
    description: str = Field(default="", max_length=255)
    is_public: bool = False
    is_runtime_mutable: bool = True
    expected_version: int | None = Field(default=None, ge=0)
    reason: str = Field(min_length=3, max_length=255)


class SettingPublic(BaseModel):
    id: UUID
    key: str
    category: str
    value_type: str
    value_json: Any
    description: str
    is_public: bool
    is_runtime_mutable: bool
    version: int
    updated_by: UUID | None = None
    updated_at: datetime


class HospitalOnboardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=2, max_length=32)
    name: str = Field(min_length=2, max_length=255)
    legal_name: str = Field(min_length=2, max_length=255)
    registration_number: str | None = Field(default=None, max_length=128)
    timezone: str = Field(default="UTC", min_length=1, max_length=64)
    country_code: str = Field(default="IN", min_length=2, max_length=2)
    currency_code: str = Field(default="INR", min_length=3, max_length=3)
    plan_code: str = Field(default="standard", min_length=2, max_length=48)
    billing_cycle: Literal["monthly", "annual", "custom"] = "monthly"
    initial_branch_code: str = Field(default="MAIN", min_length=2, max_length=32)
    initial_branch_name: str = Field(default="Main Campus", min_length=2, max_length=255)
    owner_email: EmailStr
    owner_username: str | None = Field(default=None, min_length=3, max_length=64)
    owner_password: str | None = Field(default=None, min_length=12, max_length=128)
    allow_existing_owner_user: bool = False
    settings: dict[str, Any] = Field(default_factory=dict)

    @field_validator("code", "country_code", "currency_code", "initial_branch_code")
    @classmethod
    def _upper(cls, v: str) -> str:
        return _norm_upper(v)

    @field_validator("plan_code")
    @classmethod
    def _lower_plan(cls, v: str) -> str:
        return _norm_lower(v)

    @field_validator("owner_email")
    @classmethod
    def _lower_email(cls, v: EmailStr) -> str:
        return str(v).strip().lower()


class OnboardingWorkflowPublic(BaseModel):
    id: UUID
    idempotency_key: str
    hospital_code: str
    status: str
    current_step: str
    completed_steps: list[str]
    auth_user_id: UUID | None = None
    tenant_id: UUID | None = None
    primary_branch_id: UUID | None = None
    subscription_id: UUID | None = None
    failure_code: str | None = None
    failure_detail: str | None = None
    retry_count: int
    response_snapshot: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime


class OnboardingAbortRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=5, max_length=255)


class HospitalDirectoryPublic(BaseModel):
    tenant_id: UUID
    code: str
    name: str
    country_code: str
    lifecycle_status: str
    source_lifecycle_version: int
    entitlement_version: int
    authz_enforcement_mode: str
    subscription_tier: str
    max_branches: int
    max_users: int
    license_expires_at: datetime | None = None
    primary_branch_id: UUID | None = None
    updated_at: datetime


class HospitalLifecycleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["provisioning", "active", "suspended", "archived"]
    reason: str = Field(min_length=5, max_length=255)
    confirmation_code: str | None = Field(default=None, max_length=32)


class TrialExtendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    extra_days: int = Field(ge=1, le=90)
    reason: str = Field(min_length=5, max_length=255)


class PlanEntitlementInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feature_key: str = Field(min_length=2, max_length=128)
    enabled: bool = True
    quota_limit: int | None = Field(default=None, ge=0)

    @field_validator("feature_key")
    @classmethod
    def _clean_fk(cls, v: str) -> str:
        c = v.strip().lower()
        if not _FLAG_KEY_RE.match(c):
            raise ValueError("Invalid feature_key format.")
        return c


class PlanCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=2, max_length=48)
    name: str = Field(min_length=2, max_length=128)
    description: str = Field(default="", max_length=255)
    tier_rank: int = Field(default=1, ge=1, le=100)
    monthly_price_minor: int = Field(ge=0)
    annual_price_minor: int = Field(ge=0)
    currency_code: str = Field(default="INR", min_length=3, max_length=3)
    default_max_branches: int = Field(default=10, ge=1, le=5000)
    default_max_users: int = Field(default=500, ge=1, le=500000)
    default_storage_gb: int = Field(default=50, ge=1, le=100000)
    default_api_quota_monthly: int = Field(default=1_000_000, ge=0)
    trial_days: int = Field(default=14, ge=0, le=365)
    is_public: bool = True
    entitlements: list[PlanEntitlementInput] = Field(default_factory=list)

    @field_validator("code")
    @classmethod
    def _norm_code(cls, v: str) -> str:
        c = v.strip().lower()
        if not _CODE_RE.match(c):
            raise ValueError("Invalid plan code.")
        return c

    @field_validator("currency_code")
    @classmethod
    def _upper_curr(cls, v: str) -> str:
        return _norm_upper(v)


class PlanUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=128)
    description: str | None = Field(default=None, max_length=255)
    monthly_price_minor: int | None = Field(default=None, ge=0)
    annual_price_minor: int | None = Field(default=None, ge=0)
    default_max_branches: int | None = Field(default=None, ge=1, le=5000)
    default_max_users: int | None = Field(default=None, ge=1, le=500000)
    is_active: bool | None = None
    entitlements: list[PlanEntitlementInput] | None = None


class PlanPublic(BaseModel):
    id: UUID
    code: str
    name: str
    description: str
    tier_rank: int
    monthly_price_minor: int
    annual_price_minor: int
    currency_code: str
    default_max_branches: int
    default_max_users: int
    default_storage_gb: int
    default_api_quota_monthly: int
    trial_days: int
    is_active: bool
    is_public: bool
    entitlements: list[PlanEntitlementInput] = Field(default_factory=list)


class SubscriptionChangePlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_code: str = Field(min_length=2, max_length=48)
    billing_cycle: Literal["monthly", "annual", "custom"] | None = None
    effective_at: Literal["immediate", "period_end"] = "immediate"
    reason: str = Field(min_length=5, max_length=255)

    @field_validator("plan_code")
    @classmethod
    def _norm(cls, v: str) -> str:
        return v.strip().lower()


class SubscriptionPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    plan_id: UUID
    plan_code: str
    status: str
    billing_cycle: str
    currency_code: str
    contracted_price_minor: int
    custom_max_branches: int | None = None
    custom_max_users: int | None = None
    trial_ends_at: datetime | None = None
    current_period_start: datetime
    current_period_end: datetime
    grace_ends_at: datetime | None = None
    pending_plan_id: UUID | None = None
    version: int


class InvoiceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subtotal_minor: int = Field(ge=0)
    discount_minor: int = Field(default=0, ge=0)
    tax_minor: int = Field(default=0, ge=0)
    due_days: int = Field(default=15, ge=1, le=90)
    notes: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def _check_discount(self) -> InvoiceCreateRequest:
        if self.discount_minor > self.subtotal_minor:
            raise ValueError("discount_minor cannot exceed subtotal_minor.")
        return self


class InvoicePaymentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    amount_minor: int = Field(gt=0)
    currency_code: str = Field(min_length=3, max_length=3)
    payment_reference: str = Field(min_length=3, max_length=128)
    notes: str | None = Field(default=None, max_length=255)

    @field_validator("currency_code")
    @classmethod
    def _upper_curr(cls, v: str) -> str:
        return _norm_upper(v)


class InvoiceCreditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    amount_minor: int = Field(gt=0)
    currency_code: str = Field(min_length=3, max_length=3)
    reason: str = Field(min_length=5, max_length=255)

    @field_validator("currency_code")
    @classmethod
    def _upper_curr(cls, v: str) -> str:
        return _norm_upper(v)


class InvoiceRefundRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_ledger_entry_id: UUID
    amount_minor: int = Field(gt=0)
    currency_code: str = Field(min_length=3, max_length=3)
    reason: str = Field(min_length=5, max_length=255)

    @field_validator("currency_code")
    @classmethod
    def _upper_curr(cls, v: str) -> str:
        return _norm_upper(v)


class InvoiceVoidRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=5, max_length=255)


class LedgerEntryPublic(BaseModel):
    id: UUID
    invoice_id: UUID
    subscription_id: UUID
    target_ledger_entry_id: UUID | None = None
    tenant_id: UUID
    entry_type: str
    settlement_source: str
    amount_minor: int
    currency_code: str
    payment_reference: str | None = None
    recorded_by: UUID | None = None
    notes: str | None = None
    created_at: datetime


class InvoicePublic(BaseModel):
    id: UUID
    invoice_number: str
    subscription_id: UUID
    tenant_id: UUID
    status: str
    currency_code: str
    subtotal_minor: int
    discount_minor: int
    tax_minor: int
    total_minor: int
    amount_paid_minor: int
    period_start: datetime
    period_end: datetime
    due_at: datetime
    paid_at: datetime | None = None
    ledger_entries: list[LedgerEntryPublic] = Field(default_factory=list)


class FeatureFlagCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(min_length=2, max_length=128)
    name: str = Field(min_length=2, max_length=128)
    description: str = Field(default="", max_length=255)
    default_enabled: bool = False
    kill_switch_active: bool = False
    rollout_percentage: int = Field(default=100, ge=0, le=100)
    owner_service: str = Field(default="platform", min_length=2, max_length=64)

    @field_validator("key")
    @classmethod
    def _norm_key(cls, v: str) -> str:
        c = v.strip().lower()
        if not _FLAG_KEY_RE.match(c):
            raise ValueError("Invalid feature flag key.")
        return c


class FeatureFlagUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    default_enabled: bool | None = None
    kill_switch_active: bool | None = None
    rollout_percentage: int | None = Field(default=None, ge=0, le=100)
    is_active: bool | None = None
    reason: str = Field(min_length=3, max_length=255)


class FeatureFlagPublic(BaseModel):
    id: UUID
    key: str
    name: str
    description: str
    default_enabled: bool
    kill_switch_active: bool
    rollout_percentage: int
    owner_service: str
    is_active: bool
    version: int


class TenantEntitlementOverrideRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    quota_override: int | None = Field(default=None, ge=0)
    reason: str = Field(min_length=5, max_length=255)
    expires_at: datetime | None = None


class QuotaOverrideRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_branches: int | None = Field(default=None, ge=1, le=5000)
    max_users: int | None = Field(default=None, ge=1, le=500000)
    reason: str = Field(min_length=5, max_length=255)


class UsageCounterPublic(BaseModel):
    tenant_id: UUID
    metric_key: str
    period_key: str
    current_value: int
    quota_limit: int | None = None
    utilization_pct: float | None = None
    last_warned_pct: int
    reconciled_at: datetime | None = None


class InternalUsageReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    metric_key: str = Field(min_length=2, max_length=64)
    period_key: str = Field(default="current", min_length=1, max_length=16)
    delta: int | None = None
    absolute_value: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _one_mode(self) -> InternalUsageReportRequest:
        if (self.delta is None) == (self.absolute_value is None):
            raise ValueError("Provide either 'delta' or 'absolute_value'.")
        return self


class AnalyticsOverviewPublic(BaseModel):
    hospitals_by_status: dict[str, int]
    mrr_by_currency: dict[str, int]
    arr_by_currency: dict[str, int]
    collected_revenue_by_currency: dict[str, int]
    trial_conversion_rate: float | None = None
    logo_churn_rate: float | None = None


class PlatformAuditLogPublic(BaseModel):
    id: UUID
    correlation_id: str | None = None
    actor_user_id: UUID | None = None
    actor_session_id: UUID | None = None
    actor_service: str
    action: str
    resource_type: str
    resource_id: str | None = None
    target_tenant_id: UUID | None = None
    outcome: str
    before_state: dict[str, Any] | None = None
    after_state: dict[str, Any] | None = None
    created_at: datetime


class PlatformDlqReplayRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    queue_name: str | None = Field(default=None, min_length=3, max_length=128)
    max_messages: int = Field(default=100, ge=1, le=500)
    approve_malformed: bool = False


class PlatformDlqReplayResponse(BaseModel):
    queue_name: str
    dlq_name: str
    replayed: int
    quarantined: int = 0
    failed: int
