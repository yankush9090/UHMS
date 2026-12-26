"""Add interactive TOTP MFA tables and session assurance fields (`amr`, `mfa_verified_at`) to `auth`.

Revision ID: 0002_auth_mfa
Revises: 0001_initial_auth_schema
Create Date: 2026-12-22 00:35:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_auth_mfa"
down_revision: str | Sequence[str] | None = "0001_initial_auth_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_type t
                JOIN pg_namespace n ON n.oid = t.typnamespace
                WHERE t.typname = 'mfa_factor_status' AND n.nspname = 'auth'
            ) THEN
                CREATE TYPE auth.mfa_factor_status AS ENUM (
                    'pending_confirmation',
                    'active',
                    'revoked'
                );
            END IF;
        END
        $$;
        """
    )

    op.add_column(
        "sessions",
        sa.Column(
            "amr",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[\"pwd\"]'::jsonb"),
        ),
        schema="auth",
    )
    op.add_column(
        "sessions",
        sa.Column("mfa_verified_at", sa.DateTime(timezone=True), nullable=True),
        schema="auth",
    )

    factor_status_enum = postgresql.ENUM(
        "pending_confirmation",
        "active",
        "revoked",
        name="mfa_factor_status",
        schema="auth",
        create_type=False,
    )

    op.create_table(
        "user_mfa_factors",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("factor_type", sa.String(length=24), nullable=False, server_default="totp"),
        sa.Column("label", sa.String(length=64), nullable=False, server_default="Authenticator App"),
        sa.Column("status", factor_status_enum, nullable=False, server_default="pending_confirmation"),
        sa.Column("encrypted_secret", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("last_used_time_step", sa.BigInteger(), nullable=True),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["auth.users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name="pk_user_mfa_factors"),
        schema="auth",
    )
    op.create_index("ix_user_mfa_factors_user_id", "user_mfa_factors", ["user_id"], schema="auth")
    op.create_index(
        "ix_user_mfa_factors_active_uq",
        "user_mfa_factors",
        ["user_id", "factor_type"],
        unique=True,
        schema="auth",
        postgresql_where=sa.text("status = 'active'"),
    )

    op.create_table(
        "mfa_recovery_codes",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("factor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["factor_id"], ["auth.user_mfa_factors.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["auth.users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name="pk_mfa_recovery_codes"),
        schema="auth",
    )
    op.create_index("ix_mfa_recovery_codes_user_id", "mfa_recovery_codes", ["user_id"], schema="auth")
    op.create_index("ix_mfa_recovery_codes_factor_id", "mfa_recovery_codes", ["factor_id"], schema="auth")

    op.create_table(
        "mfa_challenges",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("session_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("purpose", sa.String(length=24), nullable=False, server_default="step_up"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["session_id"], ["auth.sessions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["auth.users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name="pk_mfa_challenges"),
        schema="auth",
    )
    op.create_index("ix_mfa_challenges_user_id", "mfa_challenges", ["user_id"], schema="auth")
    op.create_index("ix_mfa_challenges_session_id", "mfa_challenges", ["session_id"], schema="auth")
    op.create_index("ix_mfa_challenges_expires_at", "mfa_challenges", ["expires_at"], schema="auth")

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_auth') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON
                    auth.user_mfa_factors,
                    auth.mfa_recovery_codes,
                    auth.mfa_challenges
                TO svc_auth;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_auth') THEN
                REVOKE ALL PRIVILEGES ON
                    auth.mfa_challenges,
                    auth.mfa_recovery_codes,
                    auth.user_mfa_factors
                FROM svc_auth;
            END IF;
        END
        $$;
        """
    )
    op.drop_table("mfa_challenges", schema="auth")
    op.drop_table("mfa_recovery_codes", schema="auth")
    op.drop_table("user_mfa_factors", schema="auth")
    op.drop_column("sessions", "mfa_verified_at", schema="auth")
    op.drop_column("sessions", "amr", schema="auth")
    op.execute("DROP TYPE IF EXISTS auth.mfa_factor_status;")
