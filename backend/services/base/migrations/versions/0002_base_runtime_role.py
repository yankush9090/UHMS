"""Create the dedicated least-privilege runtime role `svc_base` for the BASE service.

Revision ID: 0002_base_runtime_role
Revises: 0001_initial_base_schema
Create Date: 2026-12-31 00:00:00

The BASE service owns no tables. Its serving process only needs a connection and visibility of the
`base` schema (readiness probe via information_schema). The role is therefore created without any
privilege other than LOGIN and USAGE on schema `base`.
"""

from __future__ import annotations

import os
from collections.abc import Sequence

from alembic import op

revision: str = "0002_base_runtime_role"
down_revision: str | Sequence[str] | None = "0001_initial_base_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ROLE = "svc_base"


def upgrade() -> None:
    from services.base.config import get_base_settings

    raw_password = get_base_settings().BASE_DB_PASSWORD or os.environ.get("BASE_DB_PASSWORD", "")
    role_password = raw_password.replace("'", "''")
    password_clause = f"WITH LOGIN PASSWORD '{role_password}'" if role_password else "WITH LOGIN"
    attributes = "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{_ROLE}') THEN
                CREATE ROLE {_ROLE} {password_clause} {attributes};
            ELSE
                ALTER ROLE {_ROLE} {password_clause} {attributes};
            END IF;
        END
        $$;
        """
    )
    op.execute(f"REVOKE ALL ON SCHEMA public FROM {_ROLE};")
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA base FROM {_ROLE};")
    op.execute(f"GRANT USAGE ON SCHEMA base TO {_ROLE};")


def downgrade() -> None:
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{_ROLE}') THEN
                REVOKE ALL ON SCHEMA base FROM {_ROLE};
            END IF;
        END
        $$;
        """
    )
