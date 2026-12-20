"""Add hospital/branch lifecycle versions and authoritative `revoked_context_tokens` table.

Revision ID: 0002_tenant_revoked_context
Revises: 0001_initial_tenant_schema
Create Date: 2026-12-13 15:10:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_tenant_revoked_context"
down_revision: str | Sequence[str] | None = "0001_initial_tenant_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "hospitals",
        sa.Column("lifecycle_version", sa.Integer(), nullable=False, server_default="1"),
        schema="tenant",
    )
    op.create_check_constraint(
        "ck_hospitals_lifecycle_version_positive",
        "hospitals",
        "lifecycle_version >= 1",
        schema="tenant",
    )

    op.add_column(
        "branches",
        sa.Column("lifecycle_version", sa.Integer(), nullable=False, server_default="1"),
        schema="tenant",
    )
    op.create_check_constraint(
        "ck_branches_lifecycle_version_positive",
        "branches",
        "lifecycle_version >= 1",
        schema="tenant",
    )

    op.create_table(
        "revoked_context_tokens",
        sa.Column("jti", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("jti", name="pk_revoked_context_tokens"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.hospitals.id"], name="fk_revoked_context_tokens_tenant", ondelete="CASCADE"),
        schema="tenant",
    )
    op.create_index("ix_revoked_context_tokens_tenant_id", "revoked_context_tokens", ["tenant_id"], schema="tenant")
    op.create_index("ix_revoked_context_tokens_user_id", "revoked_context_tokens", ["user_id"], schema="tenant")
    op.create_index("ix_revoked_context_tokens_expires_at", "revoked_context_tokens", ["expires_at"], schema="tenant")

    op.execute("ALTER TABLE tenant.revoked_context_tokens ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE tenant.revoked_context_tokens FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY revoked_context_tokens_select_isolation ON tenant.revoked_context_tokens
        FOR SELECT
        USING (
            user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY revoked_context_tokens_insert_isolation ON tenant.revoked_context_tokens
        FOR INSERT
        WITH CHECK (
            user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY revoked_context_tokens_update_internal ON tenant.revoked_context_tokens
        FOR UPDATE
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )
    op.execute(
        """
        CREATE POLICY revoked_context_tokens_delete_internal ON tenant.revoked_context_tokens
        FOR DELETE
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON tenant.revoked_context_tokens TO svc_tenant;")


def downgrade() -> None:
    op.execute("REVOKE ALL PRIVILEGES ON tenant.revoked_context_tokens FROM svc_tenant;")
    op.drop_table("revoked_context_tokens", schema="tenant")
    op.drop_constraint("ck_branches_lifecycle_version_positive", "branches", schema="tenant", type_="check")
    op.drop_column("branches", "lifecycle_version", schema="tenant")
    op.drop_constraint("ck_hospitals_lifecycle_version_positive", "hospitals", schema="tenant", type_="check")
    op.drop_column("hospitals", "lifecycle_version", schema="tenant")
