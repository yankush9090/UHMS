"""Pydantic v2 request and response schemas for the `tenant` microservice."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from services.tenant.models import (
    BranchStatus,
    BranchType,
    DepartmentType,
    MembershipStatus,
    TenantStatus,
)


def _norm_code(value: str) -> str:
    cleaned = value.strip().upper()
    if not cleaned:
        raise ValueError("Code cannot be blank.")
    return cleaned


class NumberingConfigInput(BaseModel):
    entity_type: str = Field(min_length=2, max_length=32)
    prefix: str = Field(min_length=1, max_length=16)
    separator: str = Field(default="-", max_length=4)
    padding_length: int = Field(default=6, ge=1, le=16)
    include_branch_code: bool = True
    include_year: bool = True
    reset_frequency: str = Field(default="yearly", pattern="^(never|yearly|monthly)$")

    @field_validator("entity_type")
    @classmethod
    def _clean_entity(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("prefix")
    @classmethod
    def _clean_prefix(cls, v: str) -> str:
        return _norm_code(v)


class NumberingConfigPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    entity_type: str
    prefix: str
    separator: str
    padding_length: int
    include_branch_code: bool
    include_year: bool
    reset_frequency: str


class HospitalPublic(BaseModel):
    id: UUID
    code: str
    name: str
    legal_name: str
    registration_number: str | None = None
    status: str
    timezone: str
    country_code: str
    currency_code: str
    subscription_tier: str
    max_branches: int
    max_users: int
    license_expires_at: datetime | None = None
    settings: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class BranchPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    code: str
    name: str
    branch_type: str
    status: str
    timezone: str
    is_primary: bool
    address: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class BranchMembershipPublic(BaseModel):
    branch_id: UUID
    is_default: bool


class MembershipPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    user_id: UUID
    status: str
    all_branches: bool
    is_bootstrap_owner: bool
    membership_version: int
    branches: list[BranchMembershipPublic] = Field(default_factory=list)
    created_at: datetime


class MyTenantItem(BaseModel):
    hospital: HospitalPublic
    membership_status: str
    all_branches: bool
    is_bootstrap_owner: bool
    membership_version: int
    accessible_branches: list[BranchPublic] = Field(default_factory=list)


class ContextSelectRequest(BaseModel):
    tenant_id: UUID
    branch_id: UUID | None = None
    use_default_branch: bool = False


class TenantContextTokenResponse(BaseModel):
    tenant_context_token: str
    token_type: str = "tenant_context"
    expires_in: int
    tenant_id: UUID
    branch_id: UUID | None = None
    membership_version: int


class ContextClearRequest(BaseModel):
    tenant_context_token: str | None = Field(default=None, min_length=16, max_length=4096)


class ContextClearResponse(BaseModel):
    cleared: bool = True


class InternalOnboardHospitalRequest(BaseModel):
    code: str = Field(min_length=2, max_length=32)
    name: str = Field(min_length=2, max_length=255)
    legal_name: str = Field(min_length=2, max_length=255)
    registration_number: str | None = Field(default=None, max_length=128)
    status: TenantStatus = TenantStatus.ACTIVE
    timezone: str = Field(default="UTC", min_length=1, max_length=64)
    country_code: str = Field(default="IN", min_length=2, max_length=2)
    currency_code: str = Field(default="INR", min_length=3, max_length=3)
    subscription_tier: str = Field(default="standard", min_length=1, max_length=64)
    max_branches: int = Field(default=10, ge=1, le=500)
    max_users: int = Field(default=500, ge=1, le=100000)
    license_expires_at: datetime | None = None
    settings: dict[str, Any] = Field(default_factory=dict)
    bootstrap_owner_user_id: UUID
    initial_branch_code: str = Field(default="MAIN", min_length=2, max_length=32)
    initial_branch_name: str = Field(default="Main Campus", min_length=2, max_length=255)
    initial_branch_address: dict[str, Any] = Field(default_factory=dict)
    default_numbering_configs: list[NumberingConfigInput] = Field(default_factory=list)

    @field_validator("code", "initial_branch_code")
    @classmethod
    def _upper_code(cls, v: str) -> str:
        return _norm_code(v)

    @field_validator("country_code", "currency_code")
    @classmethod
    def _upper_iso(cls, v: str) -> str:
        return _norm_code(v)


class InternalOnboardHospitalResponse(BaseModel):
    hospital: HospitalPublic
    primary_branch: BranchPublic
    bootstrap_membership: MembershipPublic


class InternalLifecycleRequest(BaseModel):
    status: TenantStatus
    reason: str = Field(min_length=3, max_length=255)


class InternalContextVerifyRequest(BaseModel):
    user_id: UUID
    tenant_id: UUID
    branch_id: UUID | None = None
    jti: UUID | None = None
    membership_version: int | None = Field(default=None, ge=1)
    hospital_version: int | None = Field(default=None, ge=1)
    branch_version: int | None = Field(default=None, ge=0)
    token_exp: int | None = None


class InternalContextVerifyResponse(BaseModel):
    valid: bool
    all_branches: bool
    is_bootstrap_owner: bool
    membership_version: int


class InternalScopeVerifyRequest(BaseModel):
    tenant_id: UUID
    branch_id: UUID | None = None
    department_id: UUID | None = None
    user_id: UUID | None = None


class InternalScopeVerifyResponse(BaseModel):
    valid: bool
    reason: str | None = None


class InternalRolloutSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enforcement_mode: str = Field(pattern="^(bootstrap_only|pdp_shadow_audit|pdp_strict)$")
    rollout_version: int = Field(default=1, ge=1)
    notes: str | None = Field(default=None, max_length=255)


class InternalHospitalLimitsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subscription_tier: str | None = Field(default=None, min_length=1, max_length=64)
    max_branches: int | None = Field(default=None, ge=1, le=5000)
    max_users: int | None = Field(default=None, ge=1, le=500000)
    license_expires_at: datetime | None = None
    clear_license_expiry: bool = False
    enforce_active_usage: bool = True
    reason: str = Field(default="Platform subscription sync", min_length=3, max_length=255)


class InternalHospitalUsageResponse(BaseModel):
    tenant_id: UUID
    branches_active: int
    memberships_active: int
    max_branches: int
    max_users: int
    subscription_tier: str
    license_expires_at: datetime | None = None


class HospitalSettingsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=255)
    legal_name: str | None = Field(default=None, min_length=2, max_length=255)
    registration_number: str | None = Field(default=None, max_length=128)
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    country_code: str | None = Field(default=None, min_length=2, max_length=2)
    currency_code: str | None = Field(default=None, min_length=3, max_length=3)
    settings: dict[str, Any] | None = None


class BranchCreateRequest(BaseModel):
    code: str = Field(min_length=2, max_length=32)
    name: str = Field(min_length=2, max_length=255)
    branch_type: BranchType = BranchType.SATELLITE
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    is_primary: bool = False
    address: dict[str, Any] = Field(default_factory=dict)

    @field_validator("code")
    @classmethod
    def _clean_code(cls, v: str) -> str:
        return _norm_code(v)


class BranchUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=255)
    branch_type: BranchType | None = None
    status: BranchStatus | None = None
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    address: dict[str, Any] | None = None


class DepartmentCreateRequest(BaseModel):
    branch_id: UUID | None = None
    code: str = Field(min_length=2, max_length=32)
    name: str = Field(min_length=2, max_length=255)
    department_type: DepartmentType = DepartmentType.OPD

    @field_validator("code")
    @classmethod
    def _clean_code(cls, v: str) -> str:
        return _norm_code(v)


class DepartmentUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=255)
    department_type: DepartmentType | None = None
    is_active: bool | None = None


class DepartmentPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    branch_id: UUID | None = None
    code: str
    name: str
    department_type: str
    is_active: bool
    created_at: datetime


class BuildingCreateRequest(BaseModel):
    branch_id: UUID
    code: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=2, max_length=255)

    @field_validator("code")
    @classmethod
    def _clean_code(cls, v: str) -> str:
        return _norm_code(v)


class BuildingPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    branch_id: UUID
    code: str
    name: str
    is_active: bool


class FloorCreateRequest(BaseModel):
    branch_id: UUID
    building_id: UUID
    floor_number: int = Field(ge=-10, le=200)
    name: str = Field(min_length=1, max_length=128)


class FloorPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    branch_id: UUID
    building_id: UUID
    floor_number: int
    name: str
    is_active: bool


class WardCreateRequest(BaseModel):
    branch_id: UUID
    floor_id: UUID
    department_id: UUID | None = None
    code: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=2, max_length=255)
    ward_type: str = Field(default="general", min_length=2, max_length=64)

    @field_validator("code")
    @classmethod
    def _clean_code(cls, v: str) -> str:
        return _norm_code(v)


class WardPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    branch_id: UUID
    floor_id: UUID
    department_id: UUID | None = None
    code: str
    name: str
    ward_type: str
    is_active: bool


class RoomCreateRequest(BaseModel):
    branch_id: UUID
    ward_id: UUID
    room_number: str = Field(min_length=1, max_length=32)
    room_type: str = Field(default="standard", min_length=2, max_length=64)
    capacity: int = Field(default=1, ge=1, le=500)


class RoomPublic(BaseModel):
    id: UUID
    tenant_id: UUID
    branch_id: UUID
    ward_id: UUID
    room_number: str
    room_type: str
    capacity: int
    is_active: bool


class MembershipCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    all_branches: bool = False
    branch_ids: list[UUID] = Field(default_factory=list)
    default_branch_id: UUID | None = None


class MembershipUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: MembershipStatus | None = None
    all_branches: bool | None = None
    branch_ids: list[UUID] | None = None
    default_branch_id: UUID | None = None
