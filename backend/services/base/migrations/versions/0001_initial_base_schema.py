"""Initialize isolated 'base' schema for foundation Alembic version tracking.

Revision ID: 0001_initial_base_schema
Revises:
Create Date: 2026-12-12 00:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0001_initial_base_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute('CREATE SCHEMA IF NOT EXISTS "base"')


def downgrade() -> None:
    # Keep the 'base' schema intact because Alembic tracks revisions in base.alembic_version.
    pass
