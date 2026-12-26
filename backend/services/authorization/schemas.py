"""Pydantic v2 request and response schemas for UHMS Authorization (`authorization`)."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from common.authorization import AuthorizationDecision
from services.authorization.models import (
    AssignmentStatus,
    BootstrapStatus,
    BreakGlassReviewStatus,
    BreakGlassStatus,
    PolicyEffect,
    RoleCategory,
    RoleStatus,
    RolloutEnforcementMode,
    ScopeType,
    SoDRuleType,
)

_PERM_CODE_RE = re.compile(r"^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$")
_ROLE_CODE_RE = re.compile(r"^[a-z][a-z0-9_-]{1,62}$")
_RESERVED_MODULES = frozenset(
    {
        "auth",
        "tenant",
        "authorization",
        "platform",
        "staff",
        "workforce",
        "patient",
        "scheduling",
        "encounter",
        "emr",
        "clinical_orders",
        "laboratory",
        "radiology",
        "pharmacy",
        "billing",
        "inventory",
        "notification",
        "audit",
        "ai",
    }
)


class PermissionPublic(BaseModel):
    id: UUID
    tenant_id: UUID | None = None
    code: str
    module: str
    resource: str
    action: str
    description: str
    is_system: bool
    is_inheritable: bool
    is_platform_only: bool
    requires_mfa: bool
    is_sensitive: bool
    break_glass_eligible: bool


class CustomPermissionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    resource: str = Field(min_length=2, max_length=32, pattern=r"^[a-z][a-z0-9_]*$")
    action: str = Field(min_length=2, max_length=32, pattern=r"^[a-z][a-z0-9_]*$")
    description: str = Field(default="", max_length=255)
    is_inheritable: bool = True
    requires_mfa: bool = False
    is_sensitive: bool = False


class SyncPermissionItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=5, max_length=128)
    description: str = Field(default="", max_length=255)
    is_inheritable: bool = True
    is_platform_only: bool = False
    requires_mfa: bool = False
    is_sensitive: bool = False
    break_glass_eligible: bool = False

    @field_validator("code")
    @classmethod
    def _validate_code(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _PERM_CODE_RE.match(cleaned):
            raise ValueError("Permission code must follow '<module>:<resource>:<action>'.")
        return cleaned


class InternalPermissionSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    permissions: list[SyncPermissionItem] = Field(min_length=1, max_length=100)


class InternalPermissionSyncResponse(BaseModel):
    synced_count: int
    module: str


class RolePublic(BaseModel):
    id: UUID
    tenant_id: UUID | None = None
    code: str
    name: str
    description: str
    role_category: RoleCategory
    status: RoleStatus
    is_immutable: bool
    is_tenant_template: bool
    permission_codes: list[str] = Field(default_factory=list)
    parent_role_ids: list[UUID] = Field(default_factory=list)
    created_at: datetime


class RoleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=128)
    description: str = Field(default="", max_length=255)
    role_category: RoleCategory = RoleCategory.CUSTOM
    permission_codes: list[str] = Field(default_factory=list, max_length=200)
    parent_role_ids: list[UUID] = Field(default_factory=list, max_length=10)

    @field_validator("code")
    @classmethod
    def _validate_role_code(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _ROLE_CODE_RE.match(cleaned):
            raise ValueError("Role code must match lowercase alphanumeric/dash/underscore format.")
        return cleaned


class RoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=128)
    description: str | None = Field(default=None, max_length=255)
    status: RoleStatus | None = None
    permission_codes: list[str] | None = Field(default=None, max_length=200)
    parent_role_ids: list[UUID] | None = Field(default=None, max_length=10)


class AssignmentScopePublic(BaseModel):
    branch_id: UUID | None = None
    department_id: UUID | None = None
    resource_owner_user_id: UUID | None = None


class AssignmentPublic(BaseModel):
    id: UUID
    tenant_id: UUID | None = None
    user_id: UUID
    role_id: UUID
    role_code: str
    scope_type: ScopeType
    status: AssignmentStatus
    valid_from: datetime
    valid_until: datetime | None = None
    granted_by: UUID | None = None
    scopes: list[AssignmentScopePublic] = Field(default_factory=list)
    created_at: datetime


class RoleAssignmentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    role_id: UUID
    scope_type: ScopeType
    branch_id: UUID | None = None
    department_id: UUID | None = None
    resource_owner_user_id: UUID | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    reason: str | None = Field(default=None, max_length=255)


class RoleAssignmentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AssignmentStatus | None = None
    valid_until: datetime | None = None
    reason: str | None = Field(default=None, max_length=255)


class AbacPolicyPublic(BaseModel):
    id: UUID
    tenant_id: UUID | None = None
    code: str
    name: str
    description: str
    effect: PolicyEffect
    permission_pattern: str
    resource_type: str
    condition_ast: dict[str, Any]
    priority: int
    is_mandatory: bool
    is_protected: bool
    is_active: bool


class AbacPolicyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=2, max_length=80)
    name: str = Field(min_length=2, max_length=128)
    description: str = Field(default="", max_length=255)
    effect: PolicyEffect
    permission_pattern: str = Field(min_length=3, max_length=128)
    resource_type: str = Field(min_length=1, max_length=64)
    condition_ast: dict[str, Any]
    priority: int = Field(default=100, ge=1, le=1000)
    is_mandatory: bool = True

    @field_validator("code")
    @classmethod
    def _norm_code(cls, value: str) -> str:
        return value.strip().lower()


class AbacPolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=128)
    description: str | None = Field(default=None, max_length=255)
    condition_ast: dict[str, Any] | None = None
    priority: int | None = Field(default=None, ge=1, le=1000)
    is_mandatory: bool | None = None
    is_active: bool | None = None


class SoDRulePublic(BaseModel):
    id: UUID
    tenant_id: UUID | None = None
    code: str
    name: str
    rule_type: SoDRuleType
    left_role_id: UUID | None = None
    right_role_id: UUID | None = None
    permission_code: str | None = None
    is_mandatory: bool
    is_active: bool


class SoDRuleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=2, max_length=80)
    name: str = Field(min_length=2, max_length=128)
    rule_type: SoDRuleType
    left_role_id: UUID | None = None
    right_role_id: UUID | None = None
    permission_code: str | None = Field(default=None, max_length=128)

    @field_validator("code")
    @classmethod
    def _norm_code(cls, value: str) -> str:
        return value.strip().lower()


class BreakGlassActivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason_code: str = Field(min_length=3, max_length=48)
    justification: str = Field(min_length=15, max_length=1000)
    target_resource_type: str = Field(default="patient_record", min_length=1, max_length=64)
    target_resource_id: UUID | None = None
    duration_minutes: int = Field(default=30, ge=5, le=240)

    @field_validator("target_resource_type")
    @classmethod
    def _reject_wildcard_resource_type(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or cleaned == "*":
            raise ValueError("Break-glass requires an explicit concrete target_resource_type (wildcard '*' is forbidden).")
        return cleaned


class BreakGlassReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    review_status: BreakGlassReviewStatus
    review_notes: str = Field(min_length=3, max_length=255)


class BreakGlassPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    branch_id: UUID | None = None
    user_id: UUID
    reason_code: str
    justification: str
    target_resource_type: str
    target_resource_id: UUID | None = None
    status: BreakGlassStatus
    activated_at: datetime
    expires_at: datetime
    review_status: BreakGlassReviewStatus
    reviewed_by: UUID | None = None
    reviewed_at: datetime | None = None
    review_notes: str | None = None


class DecisionLogPublic(BaseModel):
    id: UUID
    decision_id: UUID
    correlation_id: str | None = None
    tenant_id: UUID | None = None
    branch_id: UUID | None = None
    user_id: UUID | None = None
    caller_service: str
    permission_code: str
    resource_type: str
    resource_id: str | None = None
    decision: str
    reason_code: str
    policy_version: int
    break_glass_id: UUID | None = None
    created_at: datetime


class MyPermissionsResponse(BaseModel):
    user_id: UUID
    tenant_id: UUID | None = None
    branch_id: UUID | None = None
    roles: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    active_break_glass_ids: list[UUID] = Field(default_factory=list)
    policy_version: int = 1


class EvaluateSubjectInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID | None = None
    session_id: UUID | None = None
    actor_type: str = "user"
    tenant_id: UUID | None = None
    branch_id: UUID | None = None
    amr: list[str] = Field(default_factory=list)


class EvaluateResourceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(min_length=1, max_length=64)
    id: str | None = Field(default=None, max_length=64)
    tenant_id: UUID | None = None
    branch_id: UUID | None = None
    department_id: UUID | None = None
    owner_user_id: UUID | None = None
    assigned_user_ids: list[UUID] = Field(default_factory=list, max_length=100)
    created_by: UUID | None = None
    classification: str = Field(default="internal", max_length=32)
    status: str | None = Field(default=None, max_length=32)


class EvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject: EvaluateSubjectInput
    action: str = Field(min_length=5, max_length=128)
    resource: EvaluateResourceInput | None = None
    context: dict[str, Any] = Field(default_factory=dict)


class BatchEvaluateItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=5, max_length=128)
    resource: EvaluateResourceInput | None = None
    context: dict[str, Any] = Field(default_factory=dict)
    resource_assertion: str | None = None


class BatchEvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject: EvaluateSubjectInput
    items: list[BatchEvaluateItem] = Field(min_length=1, max_length=50)


class BatchEvaluateResponse(BaseModel):
    results: list[AuthorizationDecision]


class BootstrapOwnerProvisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    user_id: UUID
    reason: str = Field(default="Hospital onboarding bootstrap owner", max_length=255)


class BootstrapOwnerProvisionResponse(BaseModel):
    assignment_id: UUID
    tenant_id: UUID
    user_id: UUID
    role_code: str
    bootstrap_status: BootstrapStatus


class TenantRolloutUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enforcement_mode: RolloutEnforcementMode
    notes: str | None = Field(default=None, max_length=255)


class TenantRolloutPublic(BaseModel):
    tenant_id: UUID
    bootstrap_status: BootstrapStatus
    enforcement_mode: RolloutEnforcementMode
    rollout_version: int = 1
    notes: str | None = None
    updated_at: datetime


class DlqReplayRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    queue_name: str | None = Field(default=None, min_length=3, max_length=128)
    max_messages: int = Field(default=100, ge=1, le=500)
    approve_malformed: bool = False


class DlqReplayResponse(BaseModel):
    queue_name: str
    dlq_name: str
    replayed: int
    quarantined: int = 0
    failed: int


class InternalPlatformAssignmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    role_code: str = Field(min_length=3, max_length=64)
    reason: str = Field(default="Platform operator provisioned", min_length=3, max_length=255)
    actor_user_id: UUID | None = None


class InternalPlatformRevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="Platform operator suspended or deactivated", min_length=3, max_length=255)
    actor_user_id: UUID | None = None


class InternalPlatformRevokeResponse(BaseModel):
    user_id: UUID
    revoked_count: int
