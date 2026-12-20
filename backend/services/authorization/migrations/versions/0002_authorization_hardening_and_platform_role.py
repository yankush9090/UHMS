"""Add version/ordering/invalidation fencing columns and dedicated restricted `svc_authz_platform` role.

Revision ID: 0002_authz_hardening
Revises: 0001_initial_authorization
Create Date: 2026-12-13 23:25:00
"""

from __future__ import annotations

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_authz_hardening"
down_revision: str | Sequence[str] | None = "0001_initial_authorization"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _create_or_update_role(role_name: str, password: str) -> None:
    escaped = password.replace("'", "''")
    password_clause = f"WITH LOGIN PASSWORD '{escaped}'" if escaped else "WITH LOGIN"
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role_name}') THEN
                CREATE ROLE {role_name} {password_clause} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
            ELSE
                ALTER ROLE {role_name} {password_clause} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
            END IF;
        END
        $$;
        """
    )


def _revoke_unrelated_schemas(role_name: str) -> None:
    op.execute(f"REVOKE ALL ON SCHEMA public FROM {role_name};")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'base') THEN
                EXECUTE 'REVOKE ALL ON SCHEMA base FROM {role_name}';
            END IF;
            IF EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'auth') THEN
                EXECUTE 'REVOKE ALL ON SCHEMA auth FROM {role_name}';
            END IF;
            IF EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'tenant') THEN
                EXECUTE 'REVOKE ALL ON SCHEMA tenant FROM {role_name}';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    # C2 & D1: Durable invalidation fence & event ordering columns on `policy_versions` and `subject_versions`.
    op.add_column(
        "policy_versions",
        sa.Column("last_event_timestamp", sa.DateTime(timezone=True), nullable=True),
        schema="authorization",
    )
    op.add_column(
        "policy_versions",
        sa.Column("invalidation_pending", sa.Boolean(), nullable=False, server_default=sa.false()),
        schema="authorization",
    )

    op.add_column(
        "subject_versions",
        sa.Column("is_globally_deactivated", sa.Boolean(), nullable=False, server_default=sa.false()),
        schema="authorization",
    )
    op.add_column(
        "subject_versions",
        sa.Column("source_version", sa.BigInteger(), nullable=False, server_default="0"),
        schema="authorization",
    )
    op.add_column(
        "subject_versions",
        sa.Column("last_event_timestamp", sa.DateTime(timezone=True), nullable=True),
        schema="authorization",
    )
    op.add_column(
        "subject_versions",
        sa.Column("invalidation_pending", sa.Boolean(), nullable=False, server_default=sa.false()),
        schema="authorization",
    )

    # D3: Dedicated restricted PostgreSQL role for `/api/v1/authorization/platform/*`.
    from services.authorization.config import get_authorization_settings

    cfg = get_authorization_settings()
    platform_pw = cfg.AUTHZ_PLATFORM_DB_PASSWORD or os.environ.get("AUTHZ_PLATFORM_DB_PASSWORD", "")
    _create_or_update_role("svc_authz_platform", platform_pw)
    _revoke_unrelated_schemas("svc_authz_platform")

    op.execute('GRANT USAGE ON SCHEMA "authorization" TO svc_authz_platform;')
    op.execute(
        'GRANT SELECT, INSERT, UPDATE, DELETE ON '
        '"authorization".roles, "authorization".role_hierarchy, "authorization".role_permissions, '
        '"authorization".role_assignments, "authorization".assignment_scopes, '
        '"authorization".abac_policies, "authorization".sod_rules, "authorization".permissions TO svc_authz_platform;'
    )
    op.execute(
        'GRANT SELECT, INSERT, UPDATE ON '
        '"authorization".tenant_rollout_states, "authorization".policy_versions, "authorization".subject_versions '
        'TO svc_authz_platform;'
    )
    op.execute('GRANT SELECT, INSERT ON "authorization".decision_logs, "authorization".outbox_events TO svc_authz_platform;')
    op.execute(
        'REVOKE ALL PRIVILEGES ON "authorization".break_glass_sessions, "authorization".user_permission_denies, '
        '"authorization".processed_events FROM svc_authz_platform;'
    )
    op.execute('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA "authorization" TO svc_authz_platform;')

    # Strict `tenant_id IS NULL` RLS isolation for `svc_authz_platform` on platform policy & RBAC tables.
    # It NEVER reads/writes tenant-scoped assignments, tenant roles, tenant policies, or break-glass rows!
    for tbl in (
        "roles",
        "role_hierarchy",
        "role_permissions",
        "role_assignments",
        "assignment_scopes",
        "abac_policies",
        "sod_rules",
        "permissions",
    ):
        op.execute(
            f"""
            CREATE POLICY {tbl}_platform_only ON "authorization"."{tbl}"
            FOR ALL TO svc_authz_platform
            USING (tenant_id IS NULL)
            WITH CHECK (tenant_id IS NULL);
            """
        )

    op.execute(
        """
        CREATE POLICY decision_logs_platform_select ON "authorization".decision_logs
        FOR SELECT TO svc_authz_platform
        USING (tenant_id IS NULL);
        """
    )
    op.execute(
        """
        CREATE POLICY decision_logs_platform_insert ON "authorization".decision_logs
        FOR INSERT TO svc_authz_platform
        WITH CHECK (tenant_id IS NULL);
        """
    )
    op.execute(
        """
        CREATE POLICY outbox_events_platform_select ON "authorization".outbox_events
        FOR SELECT TO svc_authz_platform
        USING (tenant_id IS NULL);
        """
    )
    op.execute(
        """
        CREATE POLICY outbox_events_platform_insert ON "authorization".outbox_events
        FOR INSERT TO svc_authz_platform
        WITH CHECK (tenant_id IS NULL);
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_rollout_states_platform_all ON "authorization".tenant_rollout_states
        FOR ALL TO svc_authz_platform
        USING (true)
        WITH CHECK (true);
        """
    )
    op.execute(
        """
        CREATE POLICY policy_versions_platform_sentinel ON "authorization".policy_versions
        FOR ALL TO svc_authz_platform
        USING (tenant_id = '00000000-0000-0000-0000-000000000000'::uuid)
        WITH CHECK (tenant_id = '00000000-0000-0000-0000-000000000000'::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY subject_versions_platform_sentinel ON "authorization".subject_versions
        FOR ALL TO svc_authz_platform
        USING (tenant_id = '00000000-0000-0000-0000-000000000000'::uuid)
        WITH CHECK (tenant_id = '00000000-0000-0000-0000-000000000000'::uuid);
        """
    )


def downgrade() -> None:
    for tbl, pol in (
        ("roles", "roles_platform_only"),
        ("role_hierarchy", "role_hierarchy_platform_only"),
        ("role_permissions", "role_permissions_platform_only"),
        ("role_assignments", "role_assignments_platform_only"),
        ("assignment_scopes", "assignment_scopes_platform_only"),
        ("abac_policies", "abac_policies_platform_only"),
        ("sod_rules", "sod_rules_platform_only"),
        ("permissions", "permissions_platform_only"),
        ("decision_logs", "decision_logs_platform_select"),
        ("decision_logs", "decision_logs_platform_insert"),
        ("outbox_events", "outbox_events_platform_select"),
        ("outbox_events", "outbox_events_platform_insert"),
        ("tenant_rollout_states", "tenant_rollout_states_platform_all"),
        ("policy_versions", "policy_versions_platform_sentinel"),
        ("subject_versions", "subject_versions_platform_sentinel"),
    ):
        op.execute(f'DROP POLICY IF EXISTS {pol} ON "authorization"."{tbl}";')

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_authz_platform') THEN
                REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA "authorization" FROM svc_authz_platform;
                REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA "authorization" FROM svc_authz_platform;
                REVOKE USAGE ON SCHEMA "authorization" FROM svc_authz_platform;
            END IF;
        END
        $$;
        """
    )
    op.drop_column("subject_versions", "invalidation_pending", schema="authorization")
    op.drop_column("subject_versions", "last_event_timestamp", schema="authorization")
    op.drop_column("subject_versions", "source_version", schema="authorization")
    op.drop_column("subject_versions", "is_globally_deactivated", schema="authorization")
    op.drop_column("policy_versions", "invalidation_pending", schema="authorization")
    op.drop_column("policy_versions", "last_event_timestamp", schema="authorization")
