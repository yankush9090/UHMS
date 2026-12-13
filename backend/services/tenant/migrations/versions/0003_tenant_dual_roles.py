"""Separate Tenant PostgreSQL privileges into `svc_tenant_runtime` and `svc_tenant_internal`.

Revision ID: 0003_tenant_dual_roles
Revises: 0002_tenant_revoked_context
Create Date: 2026-12-13 21:00:00
"""

from __future__ import annotations

import os
from collections.abc import Sequence

from alembic import op

revision: str = "0003_tenant_dual_roles"
down_revision: str | Sequence[str] | None = "0002_tenant_revoked_context"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_STRICT_TENANT_TABLES = (
    "departments",
    "buildings",
    "floors",
    "wards",
    "rooms",
    "numbering_configs",
)


def _create_or_update_role(role_name: str, password: str) -> None:
    escaped = password.replace("'", "''")
    password_clause = f"WITH LOGIN PASSWORD '{escaped}'" if escaped else "WITH LOGIN"
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role_name}') THEN
                CREATE ROLE {role_name} {password_clause} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            ELSE
                ALTER ROLE {role_name} {password_clause} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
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
        END
        $$;
        """
    )


def _drop_legacy_policies() -> None:
    for tbl in _STRICT_TENANT_TABLES:
        op.execute(f'DROP POLICY IF EXISTS {tbl}_tenant_isolation ON tenant."{tbl}";')
    op.execute("DROP POLICY IF EXISTS branches_select_isolation ON tenant.branches;")
    op.execute("DROP POLICY IF EXISTS branches_write_isolation ON tenant.branches;")
    op.execute("DROP POLICY IF EXISTS branch_memberships_select_isolation ON tenant.branch_memberships;")
    op.execute("DROP POLICY IF EXISTS branch_memberships_write_isolation ON tenant.branch_memberships;")
    op.execute("DROP POLICY IF EXISTS tenant_memberships_select_isolation ON tenant.tenant_memberships;")
    op.execute("DROP POLICY IF EXISTS tenant_memberships_write_isolation ON tenant.tenant_memberships;")
    op.execute("DROP POLICY IF EXISTS hospitals_select_isolation ON tenant.hospitals;")
    op.execute("DROP POLICY IF EXISTS hospitals_update_isolation ON tenant.hospitals;")
    op.execute("DROP POLICY IF EXISTS hospitals_insert_internal ON tenant.hospitals;")
    op.execute("DROP POLICY IF EXISTS hospitals_delete_internal ON tenant.hospitals;")
    op.execute("DROP POLICY IF EXISTS onboarding_idempotency_internal_only ON tenant.onboarding_idempotency;")
    op.execute("DROP POLICY IF EXISTS outbox_events_tenant_isolation ON tenant.outbox_events;")
    op.execute("DROP POLICY IF EXISTS processed_events_internal_only ON tenant.processed_events;")
    op.execute("DROP POLICY IF EXISTS revoked_context_tokens_select_isolation ON tenant.revoked_context_tokens;")
    op.execute("DROP POLICY IF EXISTS revoked_context_tokens_insert_isolation ON tenant.revoked_context_tokens;")
    op.execute("DROP POLICY IF EXISTS revoked_context_tokens_update_internal ON tenant.revoked_context_tokens;")
    op.execute("DROP POLICY IF EXISTS revoked_context_tokens_delete_internal ON tenant.revoked_context_tokens;")


def _drop_dual_role_policies() -> None:
    for tbl in _STRICT_TENANT_TABLES:
        op.execute(f'DROP POLICY IF EXISTS {tbl}_runtime_isolation ON tenant."{tbl}";')
        op.execute(f'DROP POLICY IF EXISTS {tbl}_internal_isolation ON tenant."{tbl}";')
    for policy, table in (
        ("hospitals_runtime_select", "hospitals"),
        ("hospitals_runtime_update", "hospitals"),
        ("hospitals_internal_all", "hospitals"),
        ("branches_runtime_select", "branches"),
        ("branches_runtime_insert", "branches"),
        ("branches_runtime_update", "branches"),
        ("branches_runtime_delete", "branches"),
        ("branches_internal_all", "branches"),
        ("branch_memberships_runtime_select", "branch_memberships"),
        ("branch_memberships_runtime_insert", "branch_memberships"),
        ("branch_memberships_runtime_update", "branch_memberships"),
        ("branch_memberships_runtime_delete", "branch_memberships"),
        ("branch_memberships_internal_all", "branch_memberships"),
        ("tenant_memberships_runtime_select", "tenant_memberships"),
        ("tenant_memberships_runtime_insert", "tenant_memberships"),
        ("tenant_memberships_runtime_update", "tenant_memberships"),
        ("tenant_memberships_runtime_delete", "tenant_memberships"),
        ("tenant_memberships_internal_all", "tenant_memberships"),
        ("onboarding_idempotency_internal_only", "onboarding_idempotency"),
        ("outbox_events_runtime_isolation", "outbox_events"),
        ("outbox_events_internal_all", "outbox_events"),
        ("processed_events_internal_only", "processed_events"),
        ("revoked_context_tokens_runtime_select", "revoked_context_tokens"),
        ("revoked_context_tokens_runtime_insert", "revoked_context_tokens"),
        ("revoked_context_tokens_internal_all", "revoked_context_tokens"),
    ):
        op.execute(f"DROP POLICY IF EXISTS {policy} ON tenant.{table};")


def upgrade() -> None:
    from services.tenant.config import get_tenant_settings

    cfg = get_tenant_settings()
    runtime_pw = cfg.TENANT_RUNTIME_DB_PASSWORD or os.environ.get("TENANT_RUNTIME_DB_PASSWORD", "")
    internal_pw = cfg.TENANT_INTERNAL_DB_PASSWORD or os.environ.get("TENANT_INTERNAL_DB_PASSWORD", "")

    _create_or_update_role("svc_tenant_runtime", runtime_pw)
    _create_or_update_role("svc_tenant_internal", internal_pw)
    _revoke_unrelated_schemas("svc_tenant_runtime")
    _revoke_unrelated_schemas("svc_tenant_internal")

    # Retire legacy shared `svc_tenant` role privileges safely.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_tenant') THEN
                REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA tenant FROM svc_tenant;
                REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA tenant FROM svc_tenant;
                REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA tenant FROM svc_tenant;
                REVOKE USAGE ON SCHEMA tenant FROM svc_tenant;
                ALTER ROLE svc_tenant NOLOGIN;
            END IF;
        END
        $$;
        """
    )
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA tenant REVOKE ALL ON TABLES FROM svc_tenant;")

    # Least-privilege table grants for runtime vs internal roles.
    op.execute("GRANT USAGE ON SCHEMA tenant TO svc_tenant_runtime;")
    op.execute("GRANT SELECT, UPDATE ON tenant.hospitals TO svc_tenant_runtime;")
    op.execute(
        "GRANT SELECT, INSERT, UPDATE ON tenant.branches, tenant.departments, tenant.buildings, "
        "tenant.floors, tenant.wards, tenant.rooms, tenant.numbering_configs, tenant.tenant_memberships "
        "TO svc_tenant_runtime;"
    )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON tenant.branch_memberships TO svc_tenant_runtime;")
    op.execute("GRANT SELECT, INSERT ON tenant.revoked_context_tokens, tenant.outbox_events TO svc_tenant_runtime;")
    op.execute("REVOKE ALL PRIVILEGES ON tenant.onboarding_idempotency, tenant.processed_events FROM svc_tenant_runtime;")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tenant TO svc_tenant_runtime;")
    op.execute("GRANT EXECUTE ON FUNCTION tenant.user_has_active_membership(UUID, UUID) TO svc_tenant_runtime;")
    op.execute("GRANT EXECUTE ON FUNCTION tenant.user_owns_membership(UUID, UUID) TO svc_tenant_runtime;")
    op.execute("GRANT EXECUTE ON FUNCTION tenant.user_can_view_branch(UUID, UUID, UUID) TO svc_tenant_runtime;")

    op.execute("GRANT USAGE ON SCHEMA tenant TO svc_tenant_internal;")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenant TO svc_tenant_internal;")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tenant TO svc_tenant_internal;")
    op.execute("GRANT EXECUTE ON FUNCTION tenant.user_has_active_membership(UUID, UUID) TO svc_tenant_internal;")
    op.execute("GRANT EXECUTE ON FUNCTION tenant.user_owns_membership(UUID, UUID) TO svc_tenant_internal;")
    op.execute("GRANT EXECUTE ON FUNCTION tenant.user_can_view_branch(UUID, UUID, UUID) TO svc_tenant_internal;")
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA tenant GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO svc_tenant_internal;")

    # Replace shared RLS policies with strict role-scoped policies:
    # `svc_tenant_runtime` NEVER inspects `app.internal_service`.
    _drop_legacy_policies()

    for tbl in _STRICT_TENANT_TABLES:
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_isolation ON tenant."{tbl}"
            FOR ALL TO svc_tenant_runtime
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_internal_isolation ON tenant."{tbl}"
            FOR ALL TO svc_tenant_internal
            USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
            WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
            """
        )

    op.execute(
        """
        CREATE POLICY hospitals_runtime_select ON tenant.hospitals
        FOR SELECT TO svc_tenant_runtime
        USING (
            id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR (
                NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL
                AND status = 'active'
                AND deleted_at IS NULL
                AND tenant.user_has_active_membership(
                    id,
                    NULLIF(current_setting('app.current_user_id', true), '')::uuid
                )
            )
        );
        """
    )
    op.execute(
        """
        CREATE POLICY hospitals_runtime_update ON tenant.hospitals
        FOR UPDATE TO svc_tenant_runtime
        USING (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY hospitals_internal_all ON tenant.hospitals
        FOR ALL TO svc_tenant_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    op.execute(
        """
        CREATE POLICY branches_runtime_select ON tenant.branches
        FOR SELECT TO svc_tenant_runtime
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR (
                NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL
                AND status = 'active'
                AND deleted_at IS NULL
                AND tenant.user_can_view_branch(
                    tenant_id,
                    id,
                    NULLIF(current_setting('app.current_user_id', true), '')::uuid
                )
            )
        );
        """
    )
    op.execute(
        """
        CREATE POLICY branches_runtime_insert ON tenant.branches
        FOR INSERT TO svc_tenant_runtime
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY branches_runtime_update ON tenant.branches
        FOR UPDATE TO svc_tenant_runtime
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY branches_runtime_delete ON tenant.branches
        FOR DELETE TO svc_tenant_runtime
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY branches_internal_all ON tenant.branches
        FOR ALL TO svc_tenant_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    op.execute(
        """
        CREATE POLICY branch_memberships_runtime_select ON tenant.branch_memberships
        FOR SELECT TO svc_tenant_runtime
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR (
                NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL
                AND tenant.user_owns_membership(
                    membership_id,
                    NULLIF(current_setting('app.current_user_id', true), '')::uuid
                )
            )
        );
        """
    )
    op.execute(
        """
        CREATE POLICY branch_memberships_runtime_insert ON tenant.branch_memberships
        FOR INSERT TO svc_tenant_runtime
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY branch_memberships_runtime_update ON tenant.branch_memberships
        FOR UPDATE TO svc_tenant_runtime
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY branch_memberships_runtime_delete ON tenant.branch_memberships
        FOR DELETE TO svc_tenant_runtime
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY branch_memberships_internal_all ON tenant.branch_memberships
        FOR ALL TO svc_tenant_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    op.execute(
        """
        CREATE POLICY tenant_memberships_runtime_select ON tenant.tenant_memberships
        FOR SELECT TO svc_tenant_runtime
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR (
                NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                AND status = 'active'
            )
        );
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_memberships_runtime_insert ON tenant.tenant_memberships
        FOR INSERT TO svc_tenant_runtime
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_memberships_runtime_update ON tenant.tenant_memberships
        FOR UPDATE TO svc_tenant_runtime
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_memberships_runtime_delete ON tenant.tenant_memberships
        FOR DELETE TO svc_tenant_runtime
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_memberships_internal_all ON tenant.tenant_memberships
        FOR ALL TO svc_tenant_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    op.execute(
        """
        CREATE POLICY outbox_events_runtime_isolation ON tenant.outbox_events
        FOR ALL TO svc_tenant_runtime
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY outbox_events_internal_all ON tenant.outbox_events
        FOR ALL TO svc_tenant_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    op.execute(
        """
        CREATE POLICY onboarding_idempotency_internal_only ON tenant.onboarding_idempotency
        FOR ALL TO svc_tenant_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )
    op.execute(
        """
        CREATE POLICY processed_events_internal_only ON tenant.processed_events
        FOR ALL TO svc_tenant_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    op.execute(
        """
        CREATE POLICY revoked_context_tokens_runtime_select ON tenant.revoked_context_tokens
        FOR SELECT TO svc_tenant_runtime
        USING (
            user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
        );
        """
    )
    op.execute(
        """
        CREATE POLICY revoked_context_tokens_runtime_insert ON tenant.revoked_context_tokens
        FOR INSERT TO svc_tenant_runtime
        WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);
        """
    )
    op.execute(
        """
        CREATE POLICY revoked_context_tokens_internal_all ON tenant.revoked_context_tokens
        FOR ALL TO svc_tenant_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )


def downgrade() -> None:
    _drop_dual_role_policies()

    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA tenant REVOKE ALL ON TABLES FROM svc_tenant_internal;")
    for role in ("svc_tenant_runtime", "svc_tenant_internal"):
        op.execute(
            f"""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
                    REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA tenant FROM {role};
                    REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA tenant FROM {role};
                    REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA tenant FROM {role};
                    REVOKE USAGE ON SCHEMA tenant FROM {role};
                END IF;
            END
            $$;
            """
        )

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_tenant') THEN
                ALTER ROLE svc_tenant WITH LOGIN;
                GRANT USAGE ON SCHEMA tenant TO svc_tenant;
                GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenant TO svc_tenant;
                GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tenant TO svc_tenant;
                GRANT EXECUTE ON FUNCTION tenant.user_has_active_membership(UUID, UUID) TO svc_tenant;
                GRANT EXECUTE ON FUNCTION tenant.user_owns_membership(UUID, UUID) TO svc_tenant;
                GRANT EXECUTE ON FUNCTION tenant.user_can_view_branch(UUID, UUID, UUID) TO svc_tenant;
            END IF;
        END
        $$;
        """
    )
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA tenant GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO svc_tenant;")

    for tbl in _STRICT_TENANT_TABLES:
        op.execute(
            f"""
            CREATE POLICY {tbl}_tenant_isolation ON tenant."{tbl}"
            USING (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
            );
            """
        )
    op.execute(
        """
        CREATE POLICY branches_select_isolation ON tenant.branches
        FOR SELECT
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR (
                NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL
                AND status = 'active'
                AND deleted_at IS NULL
                AND tenant.user_can_view_branch(
                    tenant_id,
                    id,
                    NULLIF(current_setting('app.current_user_id', true), '')::uuid
                )
            )
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY branches_write_isolation ON tenant.branches
        FOR ALL
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        )
        WITH CHECK (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY branch_memberships_select_isolation ON tenant.branch_memberships
        FOR SELECT
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR (
                NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL
                AND tenant.user_owns_membership(
                    membership_id,
                    NULLIF(current_setting('app.current_user_id', true), '')::uuid
                )
            )
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY branch_memberships_write_isolation ON tenant.branch_memberships
        FOR ALL
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        )
        WITH CHECK (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_memberships_select_isolation ON tenant.tenant_memberships
        FOR SELECT
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR (
                NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                AND status = 'active'
            )
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_memberships_write_isolation ON tenant.tenant_memberships
        FOR ALL
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        )
        WITH CHECK (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY hospitals_select_isolation ON tenant.hospitals
        FOR SELECT
        USING (
            id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR (
                NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL
                AND status = 'active'
                AND deleted_at IS NULL
                AND tenant.user_has_active_membership(
                    id,
                    NULLIF(current_setting('app.current_user_id', true), '')::uuid
                )
            )
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY hospitals_update_isolation ON tenant.hospitals
        FOR UPDATE
        USING (
            id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        )
        WITH CHECK (
            id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY hospitals_insert_internal ON tenant.hospitals
        FOR INSERT
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )
    op.execute(
        """
        CREATE POLICY hospitals_delete_internal ON tenant.hospitals
        FOR DELETE
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )
    op.execute(
        """
        CREATE POLICY onboarding_idempotency_internal_only ON tenant.onboarding_idempotency
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )
    op.execute(
        """
        CREATE POLICY outbox_events_tenant_isolation ON tenant.outbox_events
        USING (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        )
        WITH CHECK (
            tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            OR NULLIF(current_setting('app.internal_service', true), '') = 'true'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY processed_events_internal_only ON tenant.processed_events
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )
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
