"""Persist per-tenant authorization rollout enforcement mode on `tenant.hospitals`.

Revision ID: 0004_tenant_authz_rollout_mode
Revises: 0003_tenant_dual_roles
Create Date: 2026-12-13 23:26:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_tenant_authz_rollout_mode"
down_revision: str | Sequence[str] | None = "0003_tenant_dual_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "hospitals",
        sa.Column(
            "authz_enforcement_mode",
            sa.String(32),
            nullable=False,
            server_default="bootstrap_only",
        ),
        schema="tenant",
    )
    op.create_check_constraint(
        "ck_hospitals_authz_enforcement_mode",
        "hospitals",
        "authz_enforcement_mode IN ('bootstrap_only', 'pdp_shadow_audit', 'pdp_strict')",
        schema="tenant",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_hospitals_authz_enforcement_mode",
        "hospitals",
        schema="tenant",
        type_="check",
    )
    op.drop_column("hospitals", "authz_enforcement_mode", schema="tenant")
