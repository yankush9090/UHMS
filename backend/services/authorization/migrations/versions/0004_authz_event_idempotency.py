"""Add `last_event_id` to `authorization.policy_versions` and `authorization.subject_versions` for idempotent retry/concurrency.

Revision ID: 0004_authz_event_idempotency
Revises: 0003_authz_rollout_version
Create Date: 2026-12-15 17:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID as PG_UUID

revision: str = "0004_authz_event_idempotency"
down_revision: str | Sequence[str] | None = "0003_authz_rollout_version"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "policy_versions",
        sa.Column("last_event_id", PG_UUID(as_uuid=True), nullable=True),
        schema="authorization",
    )
    op.add_column(
        "subject_versions",
        sa.Column("last_event_id", PG_UUID(as_uuid=True), nullable=True),
        schema="authorization",
    )


def downgrade() -> None:
    op.drop_column("subject_versions", "last_event_id", schema="authorization")
    op.drop_column("policy_versions", "last_event_id", schema="authorization")
