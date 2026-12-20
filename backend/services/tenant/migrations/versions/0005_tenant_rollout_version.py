"""Add monotonic `authz_rollout_version` to `tenant.hospitals`.

Revision ID: 0005_tenant_rollout_version
Revises: 0004_tenant_authz_rollout_mode
Create Date: 2026-12-14 14:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_tenant_rollout_version"
down_revision: str | Sequence[str] | None = "0004_tenant_authz_rollout_mode"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "hospitals",
        sa.Column(
            "authz_rollout_version",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
        schema="tenant",
    )
    op.create_check_constraint(
        "ck_hospitals_authz_rollout_version_nonneg",
        "hospitals",
        "authz_rollout_version >= 0",
        schema="tenant",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_hospitals_authz_rollout_version_nonneg",
        "hospitals",
        schema="tenant",
        type_="check",
    )
    op.drop_column("hospitals", "authz_rollout_version", schema="tenant")
