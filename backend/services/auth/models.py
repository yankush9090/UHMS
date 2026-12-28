"""SQLAlchemy 2.0 ORM models for the UHMS Authentication and Identity (`auth`) schema."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from common.models import TimestampMixin, UUIDPrimaryKeyMixin
from common.outbox import OutboxEventMixin, ProcessedEventMixin
from services.auth.database import Base


class AccountStatus(StrEnum):
    """Allowed global identity account lifecycle statuses."""

    PENDING_VERIFICATION = "pending_verification"
    ACTIVE = "active"
    LOCKED = "locked"
    SUSPENDED = "suspended"
    DEACTIVATED = "deactivated"


class MfaFactorStatus(StrEnum):
    """Allowed lifecycle states for user MFA factors."""

    PENDING_CONFIRMATION = "pending_confirmation"
    ACTIVE = "active"
    REVOKED = "revoked"


class User(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Platform-global user identity (independent of any single hospital/tenant)."""

    __tablename__ = "users"
    __table_args__ = (
        Index(
            "ix_users_email_active_uq",
            func.lower(text("email")),
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index(
            "ix_users_username_active_uq",
            func.lower(text("username")),
            unique=True,
            postgresql_where=text("username IS NOT NULL AND deleted_at IS NULL"),
        ),
        {"schema": "auth"},
    )

    email: Mapped[str] = mapped_column(String(255), nullable=False)
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Non-unique by default because family members may share one phone number.
    phone_e164: Mapped[str | None] = mapped_column(String(20), nullable=True)
    status: Mapped[AccountStatus] = mapped_column(
        Enum(
            AccountStatus,
            name="account_status",
            schema="auth",
            values_callable=lambda enum_cls: [item.value for item in enum_cls],
        ),
        nullable=False,
        default=AccountStatus.ACTIVE,
    )
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    phone_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    auth_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_failed_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    credentials: Mapped[UserCredential | None] = relationship(
        back_populates="user",
        uselist=False,
        cascade="all, delete-orphan",
    )
    sessions: Mapped[list[Session]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )


class UserCredential(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Isolated credential storage; never serialized in API responses."""

    __tablename__ = "user_credentials"
    __table_args__ = ({"schema": "auth"},)

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.users.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    password_updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    password_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    user: Mapped[User] = relationship(back_populates="credentials")


class Session(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """User login session and device lifecycle."""

    __tablename__ = "sessions"
    __table_args__ = ({"schema": "auth"},)

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Opaque tenant/branch references; no cross-service foreign keys.
    active_tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    active_branch_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    device_name: Mapped[str] = mapped_column(String(120), nullable=False, default="Unknown Device")
    device_fingerprint_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(
        String(45).with_variant(INET(), "postgresql"),
        nullable=True,
    )
    last_active_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    amr: Mapped[list[str]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=lambda: ["pwd"],
    )
    mfa_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)

    user: Mapped[User] = relationship(back_populates="sessions")
    refresh_tokens: Mapped[list[RefreshToken]] = relationship(
        back_populates="session",
        cascade="all, delete-orphan",
    )


class RefreshToken(Base, UUIDPrimaryKeyMixin):
    """Single-use rotating refresh token with family tracking for reuse detection."""

    __tablename__ = "refresh_tokens"
    __table_args__ = ({"schema": "auth"},)

    session_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.sessions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    family_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    replaced_by_token_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )

    session: Mapped[Session] = relationship(back_populates="refresh_tokens")


class PasswordResetToken(Base, UUIDPrimaryKeyMixin):
    """Single-use hashed password recovery token."""

    __tablename__ = "password_reset_tokens"
    __table_args__ = ({"schema": "auth"},)

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    requested_ip: Mapped[str | None] = mapped_column(
        String(45).with_variant(INET(), "postgresql"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )


class UserMfaFactor(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """AES-256-GCM encrypted TOTP MFA factor bound to a user."""

    __tablename__ = "user_mfa_factors"
    __table_args__ = (
        Index(
            "ix_user_mfa_factors_active_uq",
            "user_id",
            "factor_type",
            unique=True,
            postgresql_where=text("status = 'active'"),
        ),
        {"schema": "auth"},
    )

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    factor_type: Mapped[str] = mapped_column(String(24), nullable=False, default="totp")
    label: Mapped[str] = mapped_column(String(64), nullable=False, default="Authenticator App")
    status: Mapped[MfaFactorStatus] = mapped_column(
        Enum(
            MfaFactorStatus,
            name="mfa_factor_status",
            schema="auth",
            values_callable=lambda enum_cls: [item.value for item in enum_cls],
        ),
        nullable=False,
        default=MfaFactorStatus.PENDING_CONFIRMATION,
    )
    encrypted_secret: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
    )
    last_used_time_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MfaRecoveryCode(Base, UUIDPrimaryKeyMixin):
    """Single-use HMAC-SHA256 hashed MFA backup recovery code."""

    __tablename__ = "mfa_recovery_codes"
    __table_args__ = ({"schema": "auth"},)

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    factor_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.user_mfa_factors.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )


class MfaChallenge(Base, UUIDPrimaryKeyMixin):
    """Short-lived single-use MFA verification challenge bound to user & session."""

    __tablename__ = "mfa_challenges"
    __table_args__ = ({"schema": "auth"},)

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    session_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("auth.sessions.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    purpose: Mapped[str] = mapped_column(String(24), nullable=False, default="step_up")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )


class AuthOutboxEvent(Base, OutboxEventMixin):
    """Transactional outbox table owned by the `auth` schema."""

    __tablename__ = "outbox_events"
    __table_args__ = ({"schema": "auth"},)


class AuthProcessedEvent(Base, ProcessedEventMixin):
    """Idempotent event consumption registry owned by the `auth` schema."""

    __tablename__ = "processed_events"
    __table_args__ = ({"schema": "auth"},)
