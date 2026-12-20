"""SQLAlchemy 2.0 ORM models owned strictly by the `authorization` service."""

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
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ENUM as PG_ENUM
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from common.models import TimestampMixin, UUIDPrimaryKeyMixin
from common.outbox import OutboxEventMixin, ProcessedEventMixin
from services.authorization.database import Base

PLATFORM_SENTINEL_TENANT_ID = UUID("00000000-0000-0000-0000-000000000000")


def _enum_type(enum_cls: type[StrEnum], pg_name: str) -> PG_ENUM:
    return PG_ENUM(
        enum_cls,
        name=pg_name,
        schema="authorization",
        create_type=False,
        values_callable=lambda obj: [e.value for e in obj],
    )


class RoleCategory(StrEnum):
    SYSTEM = "system"
    PLATFORM = "platform"
    HOSPITAL = "hospital"
    BRANCH = "branch"
    CUSTOM = "custom"


class RoleStatus(StrEnum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    ARCHIVED = "archived"


class ScopeType(StrEnum):
    PLATFORM = "platform"
    TENANT = "tenant"
    BRANCH = "branch"
    DEPARTMENT = "department"
    USER_SPECIFIC = "user_specific"
    ASSIGNED_RESOURCE = "assigned_resource"


class AssignmentStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"
    EXPIRED = "expired"


class PolicyEffect(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class SoDRuleType(StrEnum):
    STATIC_ROLE_CONFLICT = "static_role_conflict"
    DYNAMIC_SAME_ACTOR = "dynamic_same_actor"


class BreakGlassStatus(StrEnum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"


class BreakGlassReviewStatus(StrEnum):
    PENDING_REVIEW = "pending_review"
    APPROVED = "approved"
    FLAGGED_VIOLATION = "flagged_violation"


class DecisionOutcome(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class BootstrapStatus(StrEnum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"


class RolloutEnforcementMode(StrEnum):
    BOOTSTRAP_ONLY = "bootstrap_only"
    PDP_SHADOW_AUDIT = "pdp_shadow_audit"
    PDP_STRICT = "pdp_strict"


class Permission(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Canonical `<module>:<resource>:<action>` permission catalogue entry."""

    __tablename__ = "permissions"
    __table_args__ = (
        Index("ix_permissions_code_uq", func.lower(text("code")), unique=True),
        CheckConstraint(
            "(is_system IS TRUE AND tenant_id IS NULL) OR (is_system IS FALSE AND tenant_id IS NOT NULL)",
            name="ck_permissions_system_tenant_scope",
        ),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    code: Mapped[str] = mapped_column(String(128), nullable=False)
    module: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    resource: Mapped[str] = mapped_column(String(48), nullable=False)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    is_system: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_inheritable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_platform_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    requires_mfa: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_sensitive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    break_glass_eligible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class Role(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """RBAC role definition (`system`, `platform`, `hospital`, `branch`, or `custom`)."""

    __tablename__ = "roles"
    __table_args__ = (
        Index(
            "ix_roles_scope_code_uq",
            text("COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)"),
            func.lower(text("code")),
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        CheckConstraint(
            "(role_category IN ('system', 'platform') AND tenant_id IS NULL) "
            "OR (role_category IN ('hospital', 'branch', 'custom') AND tenant_id IS NOT NULL)",
            name="ck_roles_category_tenant",
        ),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    code: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    role_category: Mapped[RoleCategory] = mapped_column(
        _enum_type(RoleCategory, "role_category"),
        nullable=False,
        default=RoleCategory.CUSTOM,
    )
    status: Mapped[RoleStatus] = mapped_column(
        _enum_type(RoleStatus, "role_status"),
        nullable=False,
        default=RoleStatus.ACTIVE,
    )
    is_immutable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_tenant_template: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RoleHierarchy(Base, UUIDPrimaryKeyMixin):
    """Bounded role inheritance edge (`child_role` inherits `parent_role` inheritable permissions)."""

    __tablename__ = "role_hierarchy"
    __table_args__ = (
        UniqueConstraint("parent_role_id", "child_role_id", name="uq_role_hierarchy_edge"),
        CheckConstraint("parent_role_id <> child_role_id", name="ck_role_hierarchy_no_self_loop"),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    parent_role_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("authorization.roles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    child_role_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("authorization.roles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class RolePermission(Base, UUIDPrimaryKeyMixin):
    """Role-to-permission grant mapping."""

    __tablename__ = "role_permissions"
    __table_args__ = (
        UniqueConstraint("role_id", "permission_id", name="uq_role_permissions_pair"),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    role_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("authorization.roles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    permission_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("authorization.permissions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class RoleAssignment(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Subject-to-role binding with explicit scope type and optional temporal window."""

    __tablename__ = "role_assignments"
    __table_args__ = (
        Index("ix_role_assignments_lookup", "tenant_id", "user_id", "status"),
        CheckConstraint(
            "(scope_type = 'platform' AND tenant_id IS NULL) OR (scope_type <> 'platform' AND tenant_id IS NOT NULL)",
            name="ck_role_assignments_scope_tenant",
        ),
        CheckConstraint(
            "valid_until IS NULL OR valid_until > valid_from",
            name="ck_role_assignments_valid_window",
        ),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    role_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("authorization.roles.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    scope_type: Mapped[ScopeType] = mapped_column(
        _enum_type(ScopeType, "scope_type"),
        nullable=False,
    )
    status: Mapped[AssignmentStatus] = mapped_column(
        _enum_type(AssignmentStatus, "assignment_status"),
        nullable=False,
        default=AssignmentStatus.ACTIVE,
    )
    valid_from: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    granted_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    subject_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class AssignmentScope(Base, UUIDPrimaryKeyMixin):
    """Target branch/department/owner constraints attached to a RoleAssignment."""

    __tablename__ = "assignment_scopes"
    __table_args__ = ({"schema": "authorization"},)

    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    assignment_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("authorization.role_assignments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    branch_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    department_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    resource_owner_user_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)


class UserPermissionDeny(Base, UUIDPrimaryKeyMixin):
    """Per-user explicit negative permission override (always wins over role grants)."""

    __tablename__ = "user_permission_denies"
    __table_args__ = (
        Index("ix_user_permission_denies_lookup", "tenant_id", "user_id", "permission_id"),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    permission_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("authorization.permissions.id", ondelete="CASCADE"),
        nullable=False,
    )
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    granted_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class AbacPolicy(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Declarative deterministic ABAC rule (`allow` mandatory/advisory or `explicit deny`)."""

    __tablename__ = "abac_policies"
    __table_args__ = (
        Index(
            "ix_abac_policies_code_uq",
            text("COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)"),
            func.lower(text("code")),
            unique=True,
        ),
        Index("ix_abac_policies_eval", "tenant_id", "effect", "is_active", "priority"),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    code: Mapped[str] = mapped_column(String(80), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    effect: Mapped[PolicyEffect] = mapped_column(
        _enum_type(PolicyEffect, "policy_effect"),
        nullable=False,
    )
    permission_pattern: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    condition_ast: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
    )
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    is_mandatory: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_protected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class SoDRule(Base, UUIDPrimaryKeyMixin):
    """Static mutually-exclusive role conflict or dynamic same-actor prohibition rule."""

    __tablename__ = "sod_rules"
    __table_args__ = (
        Index(
            "ix_sod_rules_code_uq",
            text("COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)"),
            func.lower(text("code")),
            unique=True,
        ),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    code: Mapped[str] = mapped_column(String(80), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    rule_type: Mapped[SoDRuleType] = mapped_column(
        _enum_type(SoDRuleType, "sod_rule_type"),
        nullable=False,
    )
    left_role_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("authorization.roles.id", ondelete="CASCADE"),
        nullable=True,
    )
    right_role_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("authorization.roles.id", ondelete="CASCADE"),
        nullable=True,
    )
    permission_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_mandatory: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class BreakGlassSession(Base, UUIDPrimaryKeyMixin):
    """Time-bounded emergency clinical override with mandatory audit justification & review."""

    __tablename__ = "break_glass_sessions"
    __table_args__ = (
        Index("ix_break_glass_active_lookup", "tenant_id", "user_id", "status", "expires_at"),
        CheckConstraint("expires_at > activated_at", name="ck_break_glass_window"),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    branch_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    reason_code: Mapped[str] = mapped_column(String(48), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    target_resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_resource_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    status: Mapped[BreakGlassStatus] = mapped_column(
        _enum_type(BreakGlassStatus, "break_glass_status"),
        nullable=False,
        default=BreakGlassStatus.ACTIVE,
    )
    activated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    review_status: Mapped[BreakGlassReviewStatus] = mapped_column(
        _enum_type(BreakGlassReviewStatus, "break_glass_review_status"),
        nullable=False,
        default=BreakGlassReviewStatus.PENDING_REVIEW,
    )
    reviewed_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(String(255), nullable=True)


class PolicyVersion(Base):
    """Authoritative monotonic policy version per tenant (or platform sentinel UUID)."""

    __tablename__ = "policy_versions"
    __table_args__ = (
        CheckConstraint("version >= 1", name="ck_policy_versions_positive"),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    last_event_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    last_event_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    invalidation_pending: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class SubjectVersion(Base):
    """Authoritative monotonic subject version & revocation state per `(tenant_id, user_id)`."""

    __tablename__ = "subject_versions"
    __table_args__ = (
        CheckConstraint("version >= 1", name="ck_subject_versions_positive"),
        {"schema": "authorization"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_globally_deactivated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    source_version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    last_event_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    last_event_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    invalidation_pending: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class TenantRolloutState(Base):
    """Per-tenant bootstrap completion and controlled PDP strict rollout tracking."""

    __tablename__ = "tenant_rollout_states"
    __table_args__ = ({"schema": "authorization"},)

    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    bootstrap_status: Mapped[BootstrapStatus] = mapped_column(
        _enum_type(BootstrapStatus, "bootstrap_status"),
        nullable=False,
        default=BootstrapStatus.PENDING,
    )
    enforcement_mode: Mapped[RolloutEnforcementMode] = mapped_column(
        _enum_type(RolloutEnforcementMode, "rollout_enforcement_mode"),
        nullable=False,
        default=RolloutEnforcementMode.BOOTSTRAP_ONLY,
    )
    rollout_version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    notes: Mapped[str | None] = mapped_column(String(255), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class DecisionLog(Base, UUIDPrimaryKeyMixin):
    """Append-only PHI-free audit log of authorization evaluations."""

    __tablename__ = "decision_logs"
    __table_args__ = (
        Index("ix_decision_logs_tenant_created", "tenant_id", text("created_at DESC")),
        {"schema": "authorization"},
    )

    decision_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), unique=True, nullable=False, index=True)
    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    branch_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    user_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True, index=True)
    caller_service: Mapped[str] = mapped_column(String(48), nullable=False)
    permission_code: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decision: Mapped[DecisionOutcome] = mapped_column(
        _enum_type(DecisionOutcome, "decision_outcome"),
        nullable=False,
    )
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_version: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    matched_rule_ids: Mapped[list[str]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=list,
    )
    break_glass_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    obligations: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class AuthzOutboxEvent(Base, OutboxEventMixin):
    """Transactional outbox table owned by the `authorization` service."""

    __tablename__ = "outbox_events"
    __table_args__ = ({"schema": "authorization"},)


class AuthzProcessedEvent(Base, ProcessedEventMixin):
    """Consumer idempotency ledger owned by the `authorization` service."""

    __tablename__ = "processed_events"
    __table_args__ = ({"schema": "authorization"},)


class DlqReplayState(Base):
    """Durable per-message DLQ replay budget & quarantine state across crash windows and replicas."""

    __tablename__ = "dlq_replay_states"
    __table_args__ = (
        CheckConstraint("replay_count >= 0", name="ck_dlq_replay_count_nonneg"),
        {"schema": "authorization"},
    )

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
    )
