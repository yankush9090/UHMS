"""Create initial `authorization` schema, dual roles, hardened RLS, and seeded policy catalog.

Revision ID: 0001_initial_authorization
Revises:
Create Date: 2026-12-13 21:45:00
"""

from __future__ import annotations

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from services.authorization.seed import (
    ROLE_PERMISSION_TEMPLATES,
    SYSTEM_PERMISSIONS,
    perm_uuid,
    role_perm_uuid,
    role_uuid,
    sod_uuid,
)

revision: str = "0001_initial_authorization"
down_revision: str | Sequence[str] | None = None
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
            IF EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'tenant') THEN
                EXECUTE 'REVOKE ALL ON SCHEMA tenant FROM {role_name}';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    op.execute('CREATE SCHEMA IF NOT EXISTS "authorization"')

    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'role_category' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".role_category AS ENUM ('system', 'platform', 'hospital', 'branch', 'custom');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'role_status' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".role_status AS ENUM ('active', 'inactive', 'archived');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'scope_type' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".scope_type AS ENUM ('platform', 'tenant', 'branch', 'department', 'user_specific', 'assigned_resource');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'assignment_status' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".assignment_status AS ENUM ('active', 'suspended', 'revoked', 'expired');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'policy_effect' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".policy_effect AS ENUM ('allow', 'deny');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'sod_rule_type' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".sod_rule_type AS ENUM ('static_role_conflict', 'dynamic_same_actor');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'break_glass_status' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".break_glass_status AS ENUM ('active', 'expired', 'revoked');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'break_glass_review_status' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".break_glass_review_status AS ENUM ('pending_review', 'approved', 'flagged_violation');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'decision_outcome' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".decision_outcome AS ENUM ('allow', 'deny');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'bootstrap_status' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".bootstrap_status AS ENUM ('pending', 'completed', 'failed');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'rollout_enforcement_mode' AND n.nspname = 'authorization') THEN
                CREATE TYPE "authorization".rollout_enforcement_mode AS ENUM ('bootstrap_only', 'pdp_shadow_audit', 'pdp_strict');
            END IF;
        END
        $$;
        """
    )

    role_category_enum = postgresql.ENUM("system", "platform", "hospital", "branch", "custom", name="role_category", schema="authorization", create_type=False)
    role_status_enum = postgresql.ENUM("active", "inactive", "archived", name="role_status", schema="authorization", create_type=False)
    scope_type_enum = postgresql.ENUM("platform", "tenant", "branch", "department", "user_specific", "assigned_resource", name="scope_type", schema="authorization", create_type=False)
    assignment_status_enum = postgresql.ENUM("active", "suspended", "revoked", "expired", name="assignment_status", schema="authorization", create_type=False)
    policy_effect_enum = postgresql.ENUM("allow", "deny", name="policy_effect", schema="authorization", create_type=False)
    sod_rule_type_enum = postgresql.ENUM("static_role_conflict", "dynamic_same_actor", name="sod_rule_type", schema="authorization", create_type=False)
    break_glass_status_enum = postgresql.ENUM("active", "expired", "revoked", name="break_glass_status", schema="authorization", create_type=False)
    break_glass_review_enum = postgresql.ENUM("pending_review", "approved", "flagged_violation", name="break_glass_review_status", schema="authorization", create_type=False)
    decision_outcome_enum = postgresql.ENUM("allow", "deny", name="decision_outcome", schema="authorization", create_type=False)
    bootstrap_status_enum = postgresql.ENUM("pending", "completed", "failed", name="bootstrap_status", schema="authorization", create_type=False)
    rollout_mode_enum = postgresql.ENUM("bootstrap_only", "pdp_shadow_audit", "pdp_strict", name="rollout_enforcement_mode", schema="authorization", create_type=False)

    op.create_table(
        "permissions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("code", sa.String(128), nullable=False),
        sa.Column("module", sa.String(48), nullable=False),
        sa.Column("resource", sa.String(48), nullable=False),
        sa.Column("action", sa.String(48), nullable=False),
        sa.Column("description", sa.String(255), nullable=False, server_default=""),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_inheritable", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_platform_only", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("requires_mfa", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_sensitive", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("break_glass_eligible", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_permissions"),
        sa.CheckConstraint(
            "(is_system IS TRUE AND tenant_id IS NULL) OR (is_system IS FALSE AND tenant_id IS NOT NULL)",
            name="ck_permissions_system_tenant_scope",
        ),
        schema="authorization",
    )
    op.create_index("ix_permissions_code_uq", "permissions", [sa.text("lower(code)")], unique=True, schema="authorization")
    op.create_index("ix_permissions_module", "permissions", ["module"], schema="authorization")
    op.create_index("ix_permissions_tenant_id", "permissions", ["tenant_id"], schema="authorization")

    op.create_table(
        "roles",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("code", sa.String(64), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("description", sa.String(255), nullable=False, server_default=""),
        sa.Column("role_category", role_category_enum, nullable=False, server_default="custom"),
        sa.Column("status", role_status_enum, nullable=False, server_default="active"),
        sa.Column("is_immutable", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_tenant_template", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_roles"),
        sa.CheckConstraint(
            "(role_category IN ('system', 'platform') AND tenant_id IS NULL) "
            "OR (role_category IN ('hospital', 'branch', 'custom') AND tenant_id IS NOT NULL)",
            name="ck_roles_category_tenant",
        ),
        schema="authorization",
    )
    op.create_index(
        "ix_roles_scope_code_uq",
        "roles",
        [sa.text("COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)"), sa.text("lower(code)")],
        unique=True,
        schema="authorization",
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index("ix_roles_tenant_id", "roles", ["tenant_id"], schema="authorization")

    op.create_table(
        "role_hierarchy",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("parent_role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("child_role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_role_hierarchy"),
        sa.ForeignKeyConstraint(["parent_role_id"], ["authorization.roles.id"], name="fk_role_hierarchy_parent", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["child_role_id"], ["authorization.roles.id"], name="fk_role_hierarchy_child", ondelete="CASCADE"),
        sa.UniqueConstraint("parent_role_id", "child_role_id", name="uq_role_hierarchy_edge"),
        sa.CheckConstraint("parent_role_id <> child_role_id", name="ck_role_hierarchy_no_self_loop"),
        schema="authorization",
    )
    op.create_index("ix_role_hierarchy_tenant_id", "role_hierarchy", ["tenant_id"], schema="authorization")

    op.execute(
        """
        CREATE OR REPLACE FUNCTION "authorization".enforce_role_hierarchy_integrity()
        RETURNS TRIGGER AS $$
        DECLARE
            p_tenant UUID;
            p_cat "authorization".role_category;
            p_tmpl BOOLEAN;
            c_tenant UUID;
            c_cat "authorization".role_category;
        BEGIN
            SELECT tenant_id, role_category, is_tenant_template INTO p_tenant, p_cat, p_tmpl
            FROM "authorization".roles WHERE id = NEW.parent_role_id AND deleted_at IS NULL;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Parent role does not exist.' USING ERRCODE = '23503';
            END IF;

            SELECT tenant_id, role_category INTO c_tenant, c_cat
            FROM "authorization".roles WHERE id = NEW.child_role_id AND deleted_at IS NULL;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Child role does not exist.' USING ERRCODE = '23503';
            END IF;

            IF NEW.tenant_id IS DISTINCT FROM c_tenant THEN
                RAISE EXCEPTION 'Hierarchy tenant_id must match child_role tenant_id.' USING ERRCODE = '23514';
            END IF;

            IF c_cat = 'platform' AND p_cat <> 'platform' THEN
                RAISE EXCEPTION 'Platform role cannot inherit non-platform role.' USING ERRCODE = '23514';
            END IF;

            IF c_tenant IS NOT NULL THEN
                IF p_tenant IS NOT NULL AND p_tenant <> c_tenant THEN
                    RAISE EXCEPTION 'Cross-tenant role inheritance is forbidden.' USING ERRCODE = '23514';
                END IF;
                IF p_tenant IS NULL AND NOT (p_cat = 'system' AND p_tmpl IS TRUE) THEN
                    RAISE EXCEPTION 'Tenant role may only inherit same-tenant role or tenant-template system role.' USING ERRCODE = '23514';
                END IF;
            END IF;

            IF EXISTS (
                WITH RECURSIVE walk AS (
                    SELECT child_role_id AS node, 1 AS depth FROM "authorization".role_hierarchy WHERE parent_role_id = NEW.child_role_id
                    UNION ALL
                    SELECT rh.child_role_id, w.depth + 1 FROM "authorization".role_hierarchy rh JOIN walk w ON rh.parent_role_id = w.node WHERE w.depth < 8
                )
                SELECT 1 FROM walk WHERE node = NEW.parent_role_id OR depth >= 4
            ) THEN
                RAISE EXCEPTION 'Role hierarchy cycle or maximum depth (>4) exceeded.' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = "authorization", pg_temp;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_role_hierarchy_integrity
        BEFORE INSERT OR UPDATE ON "authorization".role_hierarchy
        FOR EACH ROW
        EXECUTE FUNCTION "authorization".enforce_role_hierarchy_integrity();
        """
    )

    op.create_table(
        "role_permissions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("permission_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_role_permissions"),
        sa.ForeignKeyConstraint(["role_id"], ["authorization.roles.id"], name="fk_role_permissions_role", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["permission_id"], ["authorization.permissions.id"], name="fk_role_permissions_perm", ondelete="CASCADE"),
        sa.UniqueConstraint("role_id", "permission_id", name="uq_role_permissions_pair"),
        schema="authorization",
    )
    op.create_index("ix_role_permissions_tenant_id", "role_permissions", ["tenant_id"], schema="authorization")
    op.create_index("ix_role_permissions_role_id", "role_permissions", ["role_id"], schema="authorization")

    op.create_table(
        "role_assignments",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scope_type", scope_type_enum, nullable=False),
        sa.Column("status", assignment_status_enum, nullable=False, server_default="active"),
        sa.Column("valid_from", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("granted_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reason", sa.String(255), nullable=True),
        sa.Column("subject_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_role_assignments"),
        sa.ForeignKeyConstraint(["role_id"], ["authorization.roles.id"], name="fk_role_assignments_role", ondelete="RESTRICT"),
        sa.CheckConstraint(
            "(scope_type = 'platform' AND tenant_id IS NULL) OR (scope_type <> 'platform' AND tenant_id IS NOT NULL)",
            name="ck_role_assignments_scope_tenant",
        ),
        sa.CheckConstraint("valid_until IS NULL OR valid_until > valid_from", name="ck_role_assignments_valid_window"),
        schema="authorization",
    )
    op.create_index("ix_role_assignments_lookup", "role_assignments", ["tenant_id", "user_id", "status"], schema="authorization")
    op.create_index("ix_role_assignments_user_id", "role_assignments", ["user_id"], schema="authorization")

    op.execute(
        """
        CREATE OR REPLACE FUNCTION "authorization".enforce_assignment_role_tenant()
        RETURNS TRIGGER AS $$
        DECLARE
            r_tenant UUID;
            r_cat "authorization".role_category;
        BEGIN
            SELECT tenant_id, role_category INTO r_tenant, r_cat
            FROM "authorization".roles WHERE id = NEW.role_id AND deleted_at IS NULL;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Target role does not exist.' USING ERRCODE = '23503';
            END IF;

            IF NEW.scope_type = 'platform' THEN
                IF r_cat <> 'platform' OR r_tenant IS NOT NULL THEN
                    RAISE EXCEPTION 'Platform assignment requires a platform role.' USING ERRCODE = '23514';
                END IF;
            ELSE
                IF r_cat = 'platform' THEN
                    RAISE EXCEPTION 'Platform role cannot be assigned inside a tenant scope.' USING ERRCODE = '23514';
                END IF;
                IF r_tenant IS NOT NULL AND r_tenant <> NEW.tenant_id THEN
                    RAISE EXCEPTION 'Cross-tenant role assignment is forbidden.' USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = "authorization", pg_temp;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_role_assignments_tenant_match
        BEFORE INSERT OR UPDATE ON "authorization".role_assignments
        FOR EACH ROW
        EXECUTE FUNCTION "authorization".enforce_assignment_role_tenant();
        """
    )

    op.create_table(
        "assignment_scopes",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("assignment_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("branch_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("department_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("resource_owner_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_assignment_scopes"),
        sa.ForeignKeyConstraint(["assignment_id"], ["authorization.role_assignments.id"], name="fk_assignment_scopes_assignment", ondelete="CASCADE"),
        schema="authorization",
    )
    op.create_index("ix_assignment_scopes_tenant_id", "assignment_scopes", ["tenant_id"], schema="authorization")
    op.create_index("ix_assignment_scopes_assignment_id", "assignment_scopes", ["assignment_id"], schema="authorization")

    op.create_table(
        "user_permission_denies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("permission_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("reason", sa.String(255), nullable=False),
        sa.Column("granted_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_user_permission_denies"),
        sa.ForeignKeyConstraint(["permission_id"], ["authorization.permissions.id"], name="fk_user_permission_denies_perm", ondelete="CASCADE"),
        schema="authorization",
    )
    op.create_index("ix_user_permission_denies_lookup", "user_permission_denies", ["tenant_id", "user_id", "permission_id"], schema="authorization")

    op.create_table(
        "abac_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("code", sa.String(80), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("description", sa.String(255), nullable=False, server_default=""),
        sa.Column("effect", policy_effect_enum, nullable=False),
        sa.Column("permission_pattern", sa.String(128), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("condition_ast", postgresql.JSONB(), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="100"),
        sa.Column("is_mandatory", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_protected", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_abac_policies"),
        schema="authorization",
    )
    op.create_index(
        "ix_abac_policies_code_uq",
        "abac_policies",
        [sa.text("COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)"), sa.text("lower(code)")],
        unique=True,
        schema="authorization",
    )
    op.create_index("ix_abac_policies_eval", "abac_policies", ["tenant_id", "effect", "is_active", "priority"], schema="authorization")

    op.create_table(
        "sod_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("code", sa.String(80), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("rule_type", sod_rule_type_enum, nullable=False),
        sa.Column("left_role_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("right_role_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("permission_code", sa.String(128), nullable=True),
        sa.Column("is_mandatory", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_sod_rules"),
        sa.ForeignKeyConstraint(["left_role_id"], ["authorization.roles.id"], name="fk_sod_rules_left_role", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["right_role_id"], ["authorization.roles.id"], name="fk_sod_rules_right_role", ondelete="CASCADE"),
        schema="authorization",
    )
    op.create_index(
        "ix_sod_rules_code_uq",
        "sod_rules",
        [sa.text("COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)"), sa.text("lower(code)")],
        unique=True,
        schema="authorization",
    )

    op.create_table(
        "break_glass_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("branch_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("reason_code", sa.String(48), nullable=False),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("target_resource_type", sa.String(64), nullable=False),
        sa.Column("target_resource_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("status", break_glass_status_enum, nullable=False, server_default="active"),
        sa.Column("activated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("review_status", break_glass_review_enum, nullable=False, server_default="pending_review"),
        sa.Column("reviewed_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("review_notes", sa.String(255), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_break_glass_sessions"),
        sa.CheckConstraint("expires_at > activated_at", name="ck_break_glass_window"),
        schema="authorization",
    )
    op.create_index("ix_break_glass_active_lookup", "break_glass_sessions", ["tenant_id", "user_id", "status", "expires_at"], schema="authorization")

    op.create_table(
        "policy_versions",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False, server_default="1"),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", name="pk_policy_versions"),
        sa.CheckConstraint("version >= 1", name="ck_policy_versions_positive"),
        schema="authorization",
    )

    op.create_table(
        "subject_versions",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False, server_default="1"),
        sa.Column("is_revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "user_id", name="pk_subject_versions"),
        sa.CheckConstraint("version >= 1", name="ck_subject_versions_positive"),
        schema="authorization",
    )

    op.create_table(
        "tenant_rollout_states",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("bootstrap_status", bootstrap_status_enum, nullable=False, server_default="pending"),
        sa.Column("enforcement_mode", rollout_mode_enum, nullable=False, server_default="bootstrap_only"),
        sa.Column("notes", sa.String(255), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", name="pk_tenant_rollout_states"),
        schema="authorization",
    )

    op.create_table(
        "decision_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("decision_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("correlation_id", sa.String(128), nullable=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("branch_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("caller_service", sa.String(48), nullable=False),
        sa.Column("permission_code", sa.String(128), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.String(64), nullable=True),
        sa.Column("decision", decision_outcome_enum, nullable=False),
        sa.Column("reason_code", sa.String(64), nullable=False),
        sa.Column("policy_version", sa.BigInteger(), nullable=False, server_default="1"),
        sa.Column("matched_rule_ids", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("break_glass_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("obligations", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_decision_logs"),
        schema="authorization",
    )
    op.create_index("ix_decision_logs_decision_id", "decision_logs", ["decision_id"], unique=True, schema="authorization")
    op.create_index("ix_decision_logs_tenant_created", "decision_logs", ["tenant_id", sa.text("created_at DESC")], schema="authorization")
    op.create_index("ix_decision_logs_user_id", "decision_logs", ["user_id"], schema="authorization")

    op.create_table(
        "outbox_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_name", sa.String(128), nullable=False),
        sa.Column("event_version", sa.Integer(), nullable=False),
        sa.Column("routing_key", sa.String(128), nullable=False),
        sa.Column("correlation_id", sa.String(128), nullable=True),
        sa.Column("causation_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("payload", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.PrimaryKeyConstraint("id", name="pk_authz_outbox_events"),
        schema="authorization",
    )
    op.create_index("ix_authz_outbox_event_id", "outbox_events", ["event_id"], unique=True, schema="authorization")
    op.create_index("ix_authz_outbox_status", "outbox_events", ["status"], schema="authorization")
    op.create_index("ix_authz_outbox_next_attempt", "outbox_events", ["next_attempt_at"], schema="authorization")

    op.create_table(
        "processed_events",
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_name", sa.String(128), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.PrimaryKeyConstraint("event_id", name="pk_authz_processed_events"),
        schema="authorization",
    )

    # Seed immutable system permission catalogue, curated `hospital_owner` + baseline roles, and mandatory SoD.
    perm_tbl = sa.table(
        "permissions",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("tenant_id", postgresql.UUID(as_uuid=True)),
        sa.column("code", sa.String),
        sa.column("module", sa.String),
        sa.column("resource", sa.String),
        sa.column("action", sa.String),
        sa.column("description", sa.String),
        sa.column("is_system", sa.Boolean),
        sa.column("is_inheritable", sa.Boolean),
        sa.column("is_platform_only", sa.Boolean),
        sa.column("requires_mfa", sa.Boolean),
        sa.column("is_sensitive", sa.Boolean),
        sa.column("break_glass_eligible", sa.Boolean),
        schema="authorization",
    )
    op.bulk_insert(
        perm_tbl,
        [
            {
                "id": perm_uuid(p.code),
                "tenant_id": None,
                "code": p.code,
                "module": p.module,
                "resource": p.resource,
                "action": p.action,
                "description": p.description,
                "is_system": True,
                "is_inheritable": p.is_inheritable,
                "is_platform_only": p.is_platform_only,
                "requires_mfa": p.requires_mfa,
                "is_sensitive": p.is_sensitive,
                "break_glass_eligible": p.break_glass_eligible,
            }
            for p in SYSTEM_PERMISSIONS
        ],
    )

    role_tbl = sa.table(
        "roles",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("tenant_id", postgresql.UUID(as_uuid=True)),
        sa.column("code", sa.String),
        sa.column("name", sa.String),
        sa.column("description", sa.String),
        sa.column("role_category", role_category_enum),
        sa.column("status", role_status_enum),
        sa.column("is_immutable", sa.Boolean),
        sa.column("is_tenant_template", sa.Boolean),
        schema="authorization",
    )
    op.bulk_insert(
        role_tbl,
        [
            {
                "id": role_uuid("platform_super_admin"),
                "tenant_id": None,
                "code": "platform_super_admin",
                "name": "Platform Super Admin",
                "description": "Global platform RBAC and hospital lifecycle administrator",
                "role_category": "platform",
                "status": "active",
                "is_immutable": True,
                "is_tenant_template": False,
            },
            {
                "id": role_uuid("hospital_owner"),
                "tenant_id": None,
                "code": "hospital_owner",
                "name": "Hospital Owner",
                "description": "Curated hospital governance role provisioned only via onboarding",
                "role_category": "system",
                "status": "active",
                "is_immutable": True,
                "is_tenant_template": False,
            },
            {
                "id": role_uuid("doctor"),
                "tenant_id": None,
                "code": "doctor",
                "name": "Doctor Template",
                "description": "Clinical physician role template",
                "role_category": "system",
                "status": "active",
                "is_immutable": True,
                "is_tenant_template": True,
            },
            {
                "id": role_uuid("billing_clerk"),
                "tenant_id": None,
                "code": "billing_clerk",
                "name": "Billing Clerk Template",
                "description": "Invoice creator role template",
                "role_category": "system",
                "status": "active",
                "is_immutable": True,
                "is_tenant_template": True,
            },
            {
                "id": role_uuid("billing_approver"),
                "tenant_id": None,
                "code": "billing_approver",
                "name": "Billing Approver Template",
                "description": "Invoice and refund approver role template",
                "role_category": "system",
                "status": "active",
                "is_immutable": True,
                "is_tenant_template": True,
            },
        ],
    )

    rp_tbl = sa.table(
        "role_permissions",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("tenant_id", postgresql.UUID(as_uuid=True)),
        sa.column("role_id", postgresql.UUID(as_uuid=True)),
        sa.column("permission_id", postgresql.UUID(as_uuid=True)),
        schema="authorization",
    )
    op.bulk_insert(
        rp_tbl,
        [
            {
                "id": role_perm_uuid(rc, pc),
                "tenant_id": None,
                "role_id": role_uuid(rc),
                "permission_id": perm_uuid(pc),
            }
            for rc, perms in ROLE_PERMISSION_TEMPLATES.items()
            for pc in perms
        ],
    )

    sod_tbl = sa.table(
        "sod_rules",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("tenant_id", postgresql.UUID(as_uuid=True)),
        sa.column("code", sa.String),
        sa.column("name", sa.String),
        sa.column("rule_type", sod_rule_type_enum),
        sa.column("left_role_id", postgresql.UUID(as_uuid=True)),
        sa.column("right_role_id", postgresql.UUID(as_uuid=True)),
        sa.column("permission_code", sa.String),
        sa.column("is_mandatory", sa.Boolean),
        sa.column("is_active", sa.Boolean),
        schema="authorization",
    )
    op.bulk_insert(
        sod_tbl,
        [
            {
                "id": sod_uuid("sod-billing-clerk-approver"),
                "tenant_id": None,
                "code": "sod-billing-clerk-approver",
                "name": "Billing creator and billing approver static separation",
                "rule_type": "static_role_conflict",
                "left_role_id": role_uuid("billing_clerk"),
                "right_role_id": role_uuid("billing_approver"),
                "permission_code": None,
                "is_mandatory": True,
                "is_active": True,
            },
            {
                "id": sod_uuid("sod-dynamic-billing-invoice-approve"),
                "tenant_id": None,
                "code": "sod-dynamic-billing-invoice-approve",
                "name": "Cannot approve self-created invoice",
                "rule_type": "dynamic_same_actor",
                "left_role_id": None,
                "right_role_id": None,
                "permission_code": "billing:invoice:approve",
                "is_mandatory": True,
                "is_active": True,
            },
            {
                "id": sod_uuid("sod-dynamic-billing-refund-approve"),
                "tenant_id": None,
                "code": "sod-dynamic-billing-refund-approve",
                "name": "Cannot approve self-created refund",
                "rule_type": "dynamic_same_actor",
                "left_role_id": None,
                "right_role_id": None,
                "permission_code": "billing:refund:approve",
                "is_mandatory": True,
                "is_active": True,
            },
            {
                "id": sod_uuid("sod-dynamic-pharmacy-dispense-approve"),
                "tenant_id": None,
                "code": "sod-dynamic-pharmacy-dispense-approve",
                "name": "Cannot approve own medication dispensation",
                "rule_type": "dynamic_same_actor",
                "left_role_id": None,
                "right_role_id": None,
                "permission_code": "pharmacy:dispensation:approve",
                "is_mandatory": True,
                "is_active": True,
            },
            {
                "id": sod_uuid("sod-dynamic-break-glass-review"),
                "tenant_id": None,
                "code": "sod-dynamic-break-glass-review",
                "name": "Cannot review own break-glass emergency session",
                "rule_type": "dynamic_same_actor",
                "left_role_id": None,
                "right_role_id": None,
                "permission_code": "authorization:break_glass:review",
                "is_mandatory": True,
                "is_active": True,
            },
        ],
    )

    op.execute(
        'INSERT INTO "authorization".policy_versions (tenant_id, version) '
        "VALUES ('00000000-0000-0000-0000-000000000000'::uuid, 1) ON CONFLICT DO NOTHING;"
    )

    # Create and configure dual restricted PostgreSQL roles.
    from services.authorization.config import get_authorization_settings

    cfg = get_authorization_settings()
    runtime_pw = cfg.AUTHZ_RUNTIME_DB_PASSWORD or os.environ.get("AUTHZ_RUNTIME_DB_PASSWORD", "")
    internal_pw = cfg.AUTHZ_INTERNAL_DB_PASSWORD or os.environ.get("AUTHZ_INTERNAL_DB_PASSWORD", "")
    _create_or_update_role("svc_authz_runtime", runtime_pw)
    _create_or_update_role("svc_authz_internal", internal_pw)
    _revoke_unrelated_schemas("svc_authz_runtime")
    _revoke_unrelated_schemas("svc_authz_internal")

    op.execute('REVOKE ALL ON FUNCTION "authorization".enforce_role_hierarchy_integrity() FROM PUBLIC;')
    op.execute('REVOKE ALL ON FUNCTION "authorization".enforce_assignment_role_tenant() FROM PUBLIC;')

    # Least-privilege ACLs: `svc_authz_runtime` has ZERO privileges on internal-only tables.
    op.execute('GRANT USAGE ON SCHEMA "authorization" TO svc_authz_runtime;')
    op.execute('GRANT SELECT, INSERT ON "authorization".permissions TO svc_authz_runtime;')
    op.execute(
        'GRANT SELECT, INSERT, UPDATE, DELETE ON '
        '"authorization".roles, "authorization".role_hierarchy, "authorization".role_permissions, '
        '"authorization".role_assignments, "authorization".assignment_scopes, "authorization".user_permission_denies, '
        '"authorization".abac_policies, "authorization".sod_rules, "authorization".break_glass_sessions TO svc_authz_runtime;'
    )
    op.execute('GRANT SELECT, INSERT ON "authorization".decision_logs, "authorization".outbox_events TO svc_authz_runtime;')
    op.execute(
        'REVOKE ALL PRIVILEGES ON "authorization".policy_versions, "authorization".subject_versions, '
        '"authorization".tenant_rollout_states, "authorization".processed_events FROM svc_authz_runtime;'
    )
    op.execute('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA "authorization" TO svc_authz_runtime;')

    op.execute('GRANT USAGE ON SCHEMA "authorization" TO svc_authz_internal;')
    op.execute('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA "authorization" TO svc_authz_internal;')
    op.execute('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA "authorization" TO svc_authz_internal;')
    op.execute('ALTER DEFAULT PRIVILEGES IN SCHEMA "authorization" GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO svc_authz_internal;')

    # Hardened FORCE ROW LEVEL SECURITY on EVERY table.
    # `svc_authz_runtime` NEVER inspects `app.internal_service` and NEVER reads/writes platform rows.
    _ALL_TABLES = (
        "permissions",
        "roles",
        "role_hierarchy",
        "role_permissions",
        "role_assignments",
        "assignment_scopes",
        "user_permission_denies",
        "abac_policies",
        "sod_rules",
        "break_glass_sessions",
        "policy_versions",
        "subject_versions",
        "tenant_rollout_states",
        "decision_logs",
        "outbox_events",
        "processed_events",
    )
    for tbl in _ALL_TABLES:
        op.execute(f'ALTER TABLE "authorization"."{tbl}" ENABLE ROW LEVEL SECURITY;')
        op.execute(f'ALTER TABLE "authorization"."{tbl}" FORCE ROW LEVEL SECURITY;')

    # 1. permissions
    op.execute(
        """
        CREATE POLICY permissions_runtime_select ON "authorization".permissions
        FOR SELECT TO svc_authz_runtime
        USING (
            (tenant_id IS NOT NULL AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR (tenant_id IS NULL AND is_system IS TRUE AND is_platform_only IS FALSE)
        );
        """
    )
    op.execute(
        """
        CREATE POLICY permissions_runtime_insert ON "authorization".permissions
        FOR INSERT TO svc_authz_runtime
        WITH CHECK (
            tenant_id IS NOT NULL
            AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            AND is_system IS FALSE
            AND is_platform_only IS FALSE
        );
        """
    )
    op.execute(
        """
        CREATE POLICY permissions_internal_all ON "authorization".permissions
        FOR ALL TO svc_authz_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    # 2. roles (`svc_authz_runtime` sees own tenant + non-platform system templates ONLY; zero `platform` rows!)
    op.execute(
        """
        CREATE POLICY roles_runtime_select ON "authorization".roles
        FOR SELECT TO svc_authz_runtime
        USING (
            (tenant_id IS NOT NULL AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR (tenant_id IS NULL AND role_category = 'system')
        );
        """
    )
    op.execute(
        """
        CREATE POLICY roles_runtime_insert ON "authorization".roles
        FOR INSERT TO svc_authz_runtime
        WITH CHECK (
            tenant_id IS NOT NULL
            AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            AND role_category IN ('hospital', 'branch', 'custom')
            AND is_immutable IS FALSE
        );
        """
    )
    op.execute(
        """
        CREATE POLICY roles_runtime_update ON "authorization".roles
        FOR UPDATE TO svc_authz_runtime
        USING (
            tenant_id IS NOT NULL
            AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            AND is_immutable IS FALSE
        )
        WITH CHECK (
            tenant_id IS NOT NULL
            AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            AND role_category IN ('hospital', 'branch', 'custom')
            AND is_immutable IS FALSE
        );
        """
    )
    op.execute(
        """
        CREATE POLICY roles_runtime_delete ON "authorization".roles
        FOR DELETE TO svc_authz_runtime
        USING (
            tenant_id IS NOT NULL
            AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            AND is_immutable IS FALSE
        );
        """
    )
    op.execute(
        """
        CREATE POLICY roles_internal_all ON "authorization".roles
        FOR ALL TO svc_authz_internal
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    # 3. role_hierarchy, role_permissions, abac_policies, sod_rules (runtime sees own tenant + non-platform global defaults; writes strictly own tenant)
    for tbl in ("role_hierarchy", "role_permissions", "abac_policies", "sod_rules"):
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_select ON "authorization"."{tbl}"
            FOR SELECT TO svc_authz_runtime
            USING (
                (tenant_id IS NOT NULL AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                OR tenant_id IS NULL
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_insert ON "authorization"."{tbl}"
            FOR INSERT TO svc_authz_runtime
            WITH CHECK (
                tenant_id IS NOT NULL
                AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_update ON "authorization"."{tbl}"
            FOR UPDATE TO svc_authz_runtime
            USING (
                tenant_id IS NOT NULL
                AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            )
            WITH CHECK (
                tenant_id IS NOT NULL
                AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_delete ON "authorization"."{tbl}"
            FOR DELETE TO svc_authz_runtime
            USING (
                tenant_id IS NOT NULL
                AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_internal_all ON "authorization"."{tbl}"
            FOR ALL TO svc_authz_internal
            USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
            WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
            """
        )

    op.execute(
        'DROP POLICY abac_policies_runtime_select ON "authorization".abac_policies;'
    )
    op.execute(
        """
        CREATE POLICY abac_policies_runtime_select ON "authorization".abac_policies
        FOR SELECT TO svc_authz_runtime
        USING (
            (tenant_id IS NOT NULL AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR (tenant_id IS NULL AND permission_pattern NOT LIKE 'platform:%')
        );
        """
    )
    op.execute('DROP POLICY role_permissions_runtime_select ON "authorization".role_permissions;')
    op.execute(
        """
        CREATE POLICY role_permissions_runtime_select ON "authorization".role_permissions
        FOR SELECT TO svc_authz_runtime
        USING (
            (tenant_id IS NOT NULL AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            OR (
                tenant_id IS NULL
                AND EXISTS (
                    SELECT 1 FROM "authorization".roles r
                    WHERE r.id = role_id AND r.role_category = 'system'
                )
            )
        );
        """
    )

    # 4. Strictly tenant-scoped tables (ZERO `platform` / `tenant_id IS NULL` visibility on runtime!)
    for tbl in (
        "role_assignments",
        "assignment_scopes",
        "user_permission_denies",
        "break_glass_sessions",
    ):
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_isolation ON "authorization"."{tbl}"
            FOR ALL TO svc_authz_runtime
            USING (
                tenant_id IS NOT NULL
                AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            )
            WITH CHECK (
                tenant_id IS NOT NULL
                AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_internal_all ON "authorization"."{tbl}"
            FOR ALL TO svc_authz_internal
            USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
            WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
            """
        )

    # 5. Append-only audit & outbox tables
    for tbl in ("decision_logs", "outbox_events"):
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_select ON "authorization"."{tbl}"
            FOR SELECT TO svc_authz_runtime
            USING (
                tenant_id IS NOT NULL
                AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_insert ON "authorization"."{tbl}"
            FOR INSERT TO svc_authz_runtime
            WITH CHECK (
                tenant_id IS NOT NULL
                AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_internal_all ON "authorization"."{tbl}"
            FOR ALL TO svc_authz_internal
            USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
            WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
            """
        )

    # 6. Internal-only metadata & idempotency tables (NO policies for `svc_authz_runtime`)
    for tbl in ("policy_versions", "subject_versions", "tenant_rollout_states", "processed_events"):
        op.execute(
            f"""
            CREATE POLICY {tbl}_internal_only ON "authorization"."{tbl}"
            FOR ALL TO svc_authz_internal
            USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
            WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
            """
        )


def downgrade() -> None:
    op.execute('ALTER DEFAULT PRIVILEGES IN SCHEMA "authorization" REVOKE ALL ON TABLES FROM svc_authz_internal;')
    for role in ("svc_authz_runtime", "svc_authz_internal"):
        op.execute(
            f"""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
                    REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA "authorization" FROM {role};
                    REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA "authorization" FROM {role};
                    REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA "authorization" FROM {role};
                    REVOKE USAGE ON SCHEMA "authorization" FROM {role};
                END IF;
            END
            $$;
            """
        )

    for tbl in (
        "processed_events",
        "outbox_events",
        "decision_logs",
        "tenant_rollout_states",
        "subject_versions",
        "policy_versions",
        "break_glass_sessions",
        "sod_rules",
        "abac_policies",
        "user_permission_denies",
        "assignment_scopes",
        "role_assignments",
        "role_permissions",
        "role_hierarchy",
        "roles",
        "permissions",
    ):
        op.drop_table(tbl, schema="authorization")

    op.execute('DROP FUNCTION IF EXISTS "authorization".enforce_assignment_role_tenant();')
    op.execute('DROP FUNCTION IF EXISTS "authorization".enforce_role_hierarchy_integrity();')

    for typ in (
        "rollout_enforcement_mode",
        "bootstrap_status",
        "decision_outcome",
        "break_glass_review_status",
        "break_glass_status",
        "sod_rule_type",
        "policy_effect",
        "assignment_status",
        "scope_type",
        "role_status",
        "role_category",
    ):
        op.execute(f'DROP TYPE IF EXISTS "authorization".{typ};')
