"""Add monotonic `rollout_version` to `authorization.tenant_rollout_states`.

Revision ID: 0003_authz_rollout_version
Revises: 0002_authz_hardening
Create Date: 2026-12-14 14:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_authz_rollout_version"
down_revision: str | Sequence[str] | None = "0002_authz_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "tenant_rollout_states",
        sa.Column(
            "rollout_version",
            sa.BigInteger(),
            nullable=False,
            server_default="1",
        ),
        schema="authorization",
    )
    op.create_check_constraint(
        "ck_tenant_rollout_version_positive",
        "tenant_rollout_states",
        "rollout_version >= 1",
        schema="authorization",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_tenant_rollout_version_positive",
        "tenant_rollout_states",
        schema="authorization",
        type_="check",
    )
    op.drop_column("tenant_rollout_states", "rollout_version", schema="authorization")
