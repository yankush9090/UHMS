"""SQLAlchemy 2.0 ORM models for the UHMS Tenant Management (`tenant`) schema."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from common.models import TimestampMixin, UUIDPrimaryKeyMixin
from common.outbox import OutboxEventMixin, ProcessedEventMixin
from services.tenant.database import Base

_NULL_UUID_SENTINEL = "00000000-0000-0000-0000-000000000000"


def _enum_type(enum_cls: type[StrEnum], name: str) -> Enum:
    return Enum(
        enum_cls,
        name=name,
        schema="tenant",
        values_callable=lambda cls: [item.value for item in cls],
    )


class TenantStatus(StrEnum):
    PROVISIONING = "provisioning"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    ARCHIVED = "archived"


class BranchType(StrEnum):
    MAIN = "main"
    SATELLITE = "satellite"
    CLINIC = "clinic"


class BranchStatus(StrEnum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    MAINTENANCE = "maintenance"


class DepartmentType(StrEnum):
    OPD = "opd"
    EMERGENCY = "emergency"
    IPD = "ipd"
    ICU = "icu"
    OT = "ot"
    LAB = "lab"
    RADIOLOGY = "radiology"
    PHARMACY = "pharmacy"
    BILLING = "billing"
    ADMIN = "admin"
    OTHER = "other"


class MembershipStatus(StrEnum):
    INVITED = "invited"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REMOVED = "removed"


class Hospital(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Registered hospital/tenant organization and lifecycle/quota metadata."""

    __tablename__ = "hospitals"
    __table_args__ = (
        Index(
            "ix_hospitals_code_uq",
            func.lower(text("code")),
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        {"schema": "tenant"},
    )

    code: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    legal_name: Mapped[str] = mapped_column(String(255), nullable=False)
    registration_number: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[TenantStatus] = mapped_column(
        _enum_type(TenantStatus, "tenant_status"),
        nullable=False,
        default=TenantStatus.ACTIVE,
    )
    lifecycle_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    authz_enforcement_mode: Mapped[str] = mapped_column(
        String(32), nullable=False, default="bootstrap_only"
    )
    authz_rollout_version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    country_code: Mapped[str] = mapped_column(String(2), nullable=False, default="IN")
    currency_code: Mapped[str] = mapped_column(String(3), nullable=False, default="INR")
    subscription_tier: Mapped[str] = mapped_column(String(64), nullable=False, default="standard")
    max_branches: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    max_users: Mapped[int] = mapped_column(Integer, nullable=False, default=500)
    license_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    settings: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Branch(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Hospital branch / campus scoped strictly to a single hospital tenant."""

    __tablename__ = "branches"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_branches_tenant_id"),
        Index(
            "ix_branches_code_uq",
            "tenant_id",
            func.lower(text("code")),
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index(
            "ix_branches_single_primary_uq",
            "tenant_id",
            unique=True,
            postgresql_where=text("is_primary IS TRUE AND deleted_at IS NULL"),
        ),
        {"schema": "tenant"},
    )

    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenant.hospitals.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    code: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    branch_type: Mapped[BranchType] = mapped_column(
        _enum_type(BranchType, "branch_type"),
        nullable=False,
        default=BranchType.MAIN,
    )
    status: Mapped[BranchStatus] = mapped_column(
        _enum_type(BranchStatus, "branch_status"),
        nullable=False,
        default=BranchStatus.ACTIVE,
    )
    lifecycle_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    is_primary: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    address: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Department(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Hospital or branch-specific department with composite same-tenant/branch integrity."""

    __tablename__ = "departments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "branch_id"],
            ["tenant.branches.tenant_id", "tenant.branches.id"],
            name="fk_departments_tenant_branch",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_departments_tenant_id"),
        Index(
            "ix_departments_code_uq",
            "tenant_id",
            text(f"coalesce(branch_id, '{_NULL_UUID_SENTINEL}'::uuid)"),
            func.lower(text("code")),
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        {"schema": "tenant"},
    )

    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenant.hospitals.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    branch_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    code: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    department_type: Mapped[DepartmentType] = mapped_column(
        _enum_type(DepartmentType, "department_type"),
        nullable=False,
        default=DepartmentType.OPD,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Building(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Physical building belonging to a specific branch within a tenant."""

    __tablename__ = "buildings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "branch_id"],
            ["tenant.branches.tenant_id", "tenant.branches.id"],
            name="fk_buildings_tenant_branch",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("tenant_id", "branch_id", "id", name="uq_buildings_tenant_branch_id"),
        Index("ix_buildings_code_uq", "tenant_id", "branch_id", func.lower(text("code")), unique=True),
        {"schema": "tenant"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    branch_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    code: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class Floor(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Physical floor enforcing composite same-tenant & same-branch building ownership."""

    __tablename__ = "floors"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "branch_id", "building_id"],
            ["tenant.buildings.tenant_id", "tenant.buildings.branch_id", "tenant.buildings.id"],
            name="fk_floors_building",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("tenant_id", "branch_id", "id", name="uq_floors_tenant_branch_id"),
        UniqueConstraint("building_id", "floor_number", name="uq_floors_building_number"),
        {"schema": "tenant"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    branch_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    building_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    floor_number: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class Ward(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Hospital ward bound to same tenant/branch floor and same-tenant/branch department."""

    __tablename__ = "wards"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "branch_id", "floor_id"],
            ["tenant.floors.tenant_id", "tenant.floors.branch_id", "tenant.floors.id"],
            name="fk_wards_floor",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "department_id"],
            ["tenant.departments.tenant_id", "tenant.departments.id"],
            name="fk_wards_department",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("tenant_id", "branch_id", "id", name="uq_wards_tenant_branch_id"),
        Index("ix_wards_code_uq", "tenant_id", "branch_id", func.lower(text("code")), unique=True),
        {"schema": "tenant"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    branch_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    floor_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    department_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    code: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    ward_type: Mapped[str] = mapped_column(String(64), nullable=False, default="general")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class Room(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Physical room bound to a ward within the same tenant and branch."""

    __tablename__ = "rooms"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "branch_id", "ward_id"],
            ["tenant.wards.tenant_id", "tenant.wards.branch_id", "tenant.wards.id"],
            name="fk_rooms_ward",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("ward_id", "room_number", name="uq_rooms_ward_number"),
        CheckConstraint("capacity >= 1", name="ck_rooms_capacity_positive"),
        {"schema": "tenant"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    branch_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    ward_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    room_number: Mapped[str] = mapped_column(String(32), nullable=False)
    room_type: Mapped[str] = mapped_column(String(64), nullable=False, default="standard")
    capacity: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class NumberingConfig(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Per-tenant configurable entity numbering rule metadata."""

    __tablename__ = "numbering_configs"
    __table_args__ = (
        UniqueConstraint("tenant_id", "entity_type", name="uq_numbering_tenant_entity"),
        CheckConstraint("padding_length BETWEEN 1 AND 16", name="ck_numbering_padding"),
        {"schema": "tenant"},
    )

    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenant.hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    separator: Mapped[str] = mapped_column(String(4), nullable=False, default="-")
    padding_length: Mapped[int] = mapped_column(Integer, nullable=False, default=6)
    include_branch_code: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    include_year: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    reset_frequency: Mapped[str] = mapped_column(String(16), nullable=False, default="yearly")


class TenantMembership(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """User-to-hospital binding referencing global `auth.users.id` UUIDs (no cross-schema FK)."""

    __tablename__ = "tenant_memberships"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_tenant_memberships_tenant_id"),
        Index(
            "ix_tenant_memberships_active_user_uq",
            "tenant_id",
            "user_id",
            unique=True,
            postgresql_where=text("status != 'removed'"),
        ),
        CheckConstraint("membership_version >= 1", name="ck_membership_version_positive"),
        {"schema": "tenant"},
    )

    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenant.hospitals.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    status: Mapped[MembershipStatus] = mapped_column(
        _enum_type(MembershipStatus, "membership_status"),
        nullable=False,
        default=MembershipStatus.ACTIVE,
    )
    all_branches: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_bootstrap_owner: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    membership_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class BranchMembership(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Explicit branch access binding constrained to the same tenant membership & branch."""

    __tablename__ = "branch_memberships"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "membership_id"],
            ["tenant.tenant_memberships.tenant_id", "tenant.tenant_memberships.id"],
            name="fk_branch_memberships_membership",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "branch_id"],
            ["tenant.branches.tenant_id", "tenant.branches.id"],
            name="fk_branch_memberships_branch",
            ondelete="CASCADE",
        ),
        UniqueConstraint("membership_id", "branch_id", name="uq_branch_memberships_pair"),
        {"schema": "tenant"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    membership_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    branch_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    is_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class OnboardingIdempotency(Base):
    """Idempotency ledger for internal hospital onboarding requests."""

    __tablename__ = "onboarding_idempotency"
    __table_args__ = ({"schema": "tenant"},)

    idempotency_key: Mapped[str] = mapped_column(String(128), primary_key=True)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hospital_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    response_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class RevokedContextToken(Base):
    """Authoritative PostgreSQL record of explicitly cleared/revoked TenantContextToken JTIs."""

    __tablename__ = "revoked_context_tokens"
    __table_args__ = ({"schema": "tenant"},)

    jti: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenant.hospitals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    revoked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class TenantOutboxEvent(Base, OutboxEventMixin):
    """Transactional outbox table owned by the `tenant` service."""

    __tablename__ = "outbox_events"
    __table_args__ = ({"schema": "tenant"},)


class TenantProcessedEvent(Base, ProcessedEventMixin):
    """Consumer idempotency table owned by the `tenant` service."""

    __tablename__ = "processed_events"
    __table_args__ = ({"schema": "tenant"},)
