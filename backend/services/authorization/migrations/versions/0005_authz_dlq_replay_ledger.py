"""Add durable `authorization.dlq_replay_states` table for crash-safe multi-replica DLQ replay caps.

Revision ID: 0005_authz_dlq_replay_ledger
Revises: 0004_authz_event_idempotency
Create Date: 2026-12-20 16:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_authz_dlq_replay_ledger"
down_revision: str | Sequence[str] | None = "0004_authz_event_idempotency"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "dlq_replay_states",
        sa.Column("queue_name", sa.String(length=160), nullable=False),
        sa.Column("message_key", sa.String(length=255), nullable=False),
        sa.Column("replay_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_replayed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("quarantined_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("quarantine_reason", sa.String(length=128), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint("queue_name", "message_key", name="pk_authz_dlq_replay_states"),
        sa.CheckConstraint("replay_count >= 0", name="ck_dlq_replay_count_nonneg"),
        schema="authorization",
    )

    op.execute('ALTER TABLE "authorization".dlq_replay_states ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE "authorization".dlq_replay_states FORCE ROW LEVEL SECURITY;')
    op.execute('GRANT SELECT, INSERT, UPDATE, DELETE ON "authorization".dlq_replay_states TO svc_authz_internal;')
    op.execute('REVOKE ALL PRIVILEGES ON "authorization".dlq_replay_states FROM svc_authz_runtime, svc_authz_platform;')
    op.execute(
        """
        CREATE POLICY dlq_replay_states_internal_only ON "authorization".dlq_replay_states
        FOR ALL TO svc_authz_internal
        USING (current_setting('app.internal_service', true) = 'true')
        WITH CHECK (current_setting('app.internal_service', true) = 'true');
        """
    )


def downgrade() -> None:
    op.execute('DROP POLICY IF EXISTS dlq_replay_states_internal_only ON "authorization".dlq_replay_states;')
    op.drop_table("dlq_replay_states", schema="authorization")
