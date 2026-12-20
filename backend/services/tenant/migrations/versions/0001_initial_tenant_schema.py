"""Create initial `tenant` schema, composite FKs, RLS policies, and restricted `svc_tenant` role.

Revision ID: 0001_initial_tenant_schema
Revises:
Create Date: 2026-12-13 00:00:00
"""

from __future__ import annotations

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_tenant_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute('CREATE SCHEMA IF NOT EXISTS "tenant"')

    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'tenant_status' AND n.nspname = 'tenant') THEN
                CREATE TYPE tenant.tenant_status AS ENUM ('provisioning', 'active', 'suspended', 'archived');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'branch_type' AND n.nspname = 'tenant') THEN
                CREATE TYPE tenant.branch_type AS ENUM ('main', 'satellite', 'clinic');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'branch_status' AND n.nspname = 'tenant') THEN
                CREATE TYPE tenant.branch_status AS ENUM ('active', 'inactive', 'maintenance');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'department_type' AND n.nspname = 'tenant') THEN
                CREATE TYPE tenant.department_type AS ENUM ('opd', 'emergency', 'ipd', 'icu', 'ot', 'lab', 'radiology', 'pharmacy', 'billing', 'admin', 'other');
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typname = 'membership_status' AND n.nspname = 'tenant') THEN
                CREATE TYPE tenant.membership_status AS ENUM ('invited', 'active', 'suspended', 'removed');
            END IF;
        END
        $$;
        """
    )

    tenant_status_enum = postgresql.ENUM("provisioning", "active", "suspended", "archived", name="tenant_status", schema="tenant", create_type=False)
    branch_type_enum = postgresql.ENUM("main", "satellite", "clinic", name="branch_type", schema="tenant", create_type=False)
    branch_status_enum = postgresql.ENUM("active", "inactive", "maintenance", name="branch_status", schema="tenant", create_type=False)
    dept_type_enum = postgresql.ENUM("opd", "emergency", "ipd", "icu", "ot", "lab", "radiology", "pharmacy", "billing", "admin", "other", name="department_type", schema="tenant", create_type=False)
    membership_status_enum = postgresql.ENUM("invited", "active", "suspended", "removed", name="membership_status", schema="tenant", create_type=False)

    op.create_table(
        "hospitals",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(32), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("legal_name", sa.String(255), nullable=False),
        sa.Column("registration_number", sa.String(128), nullable=True),
        sa.Column("status", tenant_status_enum, nullable=False, server_default="active"),
        sa.Column("timezone", sa.String(64), nullable=False, server_default="UTC"),
        sa.Column("country_code", sa.String(2), nullable=False, server_default="IN"),
        sa.Column("currency_code", sa.String(3), nullable=False, server_default="INR"),
        sa.Column("subscription_tier", sa.String(64), nullable=False, server_default="standard"),
        sa.Column("max_branches", sa.Integer(), nullable=False, server_default="10"),
        sa.Column("max_users", sa.Integer(), nullable=False, server_default="500"),
        sa.Column("license_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("settings", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_hospitals"),
        schema="tenant",
    )
    op.create_index("ix_hospitals_code_uq", "hospitals", [sa.text("lower(code)")], unique=True, schema="tenant", postgresql_where=sa.text("deleted_at IS NULL"))

    op.create_table(
        "branches",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(32), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("branch_type", branch_type_enum, nullable=False, server_default="main"),
        sa.Column("status", branch_status_enum, nullable=False, server_default="active"),
        sa.Column("timezone", sa.String(64), nullable=False, server_default="UTC"),
        sa.Column("is_primary", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("address", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_branches"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.hospitals.id"], name="fk_branches_tenant", ondelete="RESTRICT"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_branches_tenant_id"),
        schema="tenant",
    )
    op.create_index("ix_branches_tenant_id", "branches", ["tenant_id"], schema="tenant")
    op.create_index("ix_branches_code_uq", "branches", ["tenant_id", sa.text("lower(code)")], unique=True, schema="tenant", postgresql_where=sa.text("deleted_at IS NULL"))
    op.create_index("ix_branches_single_primary_uq", "branches", ["tenant_id"], unique=True, schema="tenant", postgresql_where=sa.text("is_primary IS TRUE AND deleted_at IS NULL"))

    op.create_table(
        "departments",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("branch_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("code", sa.String(32), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("department_type", dept_type_enum, nullable=False, server_default="opd"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_departments"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.hospitals.id"], name="fk_departments_tenant", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["tenant_id", "branch_id"], ["tenant.branches.tenant_id", "tenant.branches.id"], name="fk_departments_tenant_branch", ondelete="RESTRICT"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_departments_tenant_id"),
        schema="tenant",
    )
    op.create_index("ix_departments_tenant_id", "departments", ["tenant_id"], schema="tenant")
    op.create_index("ix_departments_branch_id", "departments", ["branch_id"], schema="tenant")
    op.create_index(
        "ix_departments_code_uq",
        "departments",
        ["tenant_id", sa.text("coalesce(branch_id, '00000000-0000-0000-0000-000000000000'::uuid)"), sa.text("lower(code)")],
        unique=True,
        schema="tenant",
        postgresql_where=sa.text("deleted_at IS NULL"),
    )

    op.create_table(
        "buildings",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("branch_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(32), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_buildings"),
        sa.ForeignKeyConstraint(["tenant_id", "branch_id"], ["tenant.branches.tenant_id", "tenant.branches.id"], name="fk_buildings_tenant_branch", ondelete="RESTRICT"),
        sa.UniqueConstraint("tenant_id", "branch_id", "id", name="uq_buildings_tenant_branch_id"),
        schema="tenant",
    )
    op.create_index("ix_buildings_tenant_id", "buildings", ["tenant_id"], schema="tenant")
    op.create_index("ix_buildings_branch_id", "buildings", ["branch_id"], schema="tenant")
    op.create_index("ix_buildings_code_uq", "buildings", ["tenant_id", "branch_id", sa.text("lower(code)")], unique=True, schema="tenant")

    op.create_table(
        "floors",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("branch_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("building_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("floor_number", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_floors"),
        sa.ForeignKeyConstraint(["tenant_id", "branch_id", "building_id"], ["tenant.buildings.tenant_id", "tenant.buildings.branch_id", "tenant.buildings.id"], name="fk_floors_building", ondelete="RESTRICT"),
        sa.UniqueConstraint("tenant_id", "branch_id", "id", name="uq_floors_tenant_branch_id"),
        sa.UniqueConstraint("building_id", "floor_number", name="uq_floors_building_number"),
        schema="tenant",
    )
    op.create_index("ix_floors_tenant_id", "floors", ["tenant_id"], schema="tenant")
    op.create_index("ix_floors_building_id", "floors", ["building_id"], schema="tenant")

    op.create_table(
        "wards",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("branch_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("floor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("department_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("code", sa.String(32), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("ward_type", sa.String(64), nullable=False, server_default="general"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_wards"),
        sa.ForeignKeyConstraint(["tenant_id", "branch_id", "floor_id"], ["tenant.floors.tenant_id", "tenant.floors.branch_id", "tenant.floors.id"], name="fk_wards_floor", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["tenant_id", "department_id"], ["tenant.departments.tenant_id", "tenant.departments.id"], name="fk_wards_department", ondelete="RESTRICT"),
        sa.UniqueConstraint("tenant_id", "branch_id", "id", name="uq_wards_tenant_branch_id"),
        schema="tenant",
    )
    op.create_index("ix_wards_tenant_id", "wards", ["tenant_id"], schema="tenant")
    op.create_index("ix_wards_floor_id", "wards", ["floor_id"], schema="tenant")
    op.create_index("ix_wards_code_uq", "wards", ["tenant_id", "branch_id", sa.text("lower(code)")], unique=True, schema="tenant")

    # Enforce same-branch consistency when ward references a branch-specific department.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION tenant.enforce_ward_department_branch()
        RETURNS TRIGGER AS $$
        DECLARE
            dept_branch UUID;
        BEGIN
            IF NEW.department_id IS NOT NULL THEN
                SELECT d.branch_id INTO dept_branch
                FROM tenant.departments d
                WHERE d.id = NEW.department_id AND d.tenant_id = NEW.tenant_id;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Department does not belong to target tenant.' USING ERRCODE = '23503';
                END IF;
                IF dept_branch IS NOT NULL AND dept_branch <> NEW.branch_id THEN
                    RAISE EXCEPTION 'Ward branch_id must match branch-scoped department branch_id.' USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = tenant, pg_temp;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_wards_department_branch_match
        BEFORE INSERT OR UPDATE ON tenant.wards
        FOR EACH ROW
        EXECUTE FUNCTION tenant.enforce_ward_department_branch();
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION tenant.prevent_department_branch_mismatch()
        RETURNS TRIGGER AS $$
        BEGIN
            IF NEW.branch_id IS NOT NULL AND NEW.branch_id IS DISTINCT FROM OLD.branch_id THEN
                IF EXISTS (
                    SELECT 1 FROM tenant.wards w
                    WHERE w.department_id = NEW.id
                      AND w.tenant_id = NEW.tenant_id
                      AND w.branch_id <> NEW.branch_id
                ) THEN
                    RAISE EXCEPTION 'Cannot reassign department branch while wards in another branch reference it.' USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = tenant, pg_temp;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_departments_branch_update_guard
        BEFORE UPDATE OF branch_id ON tenant.departments
        FOR EACH ROW
        EXECUTE FUNCTION tenant.prevent_department_branch_mismatch();
        """
    )

    op.create_table(
        "rooms",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("branch_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ward_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("room_number", sa.String(32), nullable=False),
        sa.Column("room_type", sa.String(64), nullable=False, server_default="standard"),
        sa.Column("capacity", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_rooms"),
        sa.ForeignKeyConstraint(["tenant_id", "branch_id", "ward_id"], ["tenant.wards.tenant_id", "tenant.wards.branch_id", "tenant.wards.id"], name="fk_rooms_ward", ondelete="RESTRICT"),
        sa.UniqueConstraint("ward_id", "room_number", name="uq_rooms_ward_number"),
        sa.CheckConstraint("capacity >= 1", name="ck_rooms_capacity_positive"),
        schema="tenant",
    )
    op.create_index("ix_rooms_tenant_id", "rooms", ["tenant_id"], schema="tenant")
    op.create_index("ix_rooms_ward_id", "rooms", ["ward_id"], schema="tenant")

    op.create_table(
        "numbering_configs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entity_type", sa.String(32), nullable=False),
        sa.Column("prefix", sa.String(16), nullable=False),
        sa.Column("separator", sa.String(4), nullable=False, server_default="-"),
        sa.Column("padding_length", sa.Integer(), nullable=False, server_default="6"),
        sa.Column("include_branch_code", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("include_year", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("reset_frequency", sa.String(16), nullable=False, server_default="yearly"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_numbering_configs"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.hospitals.id"], name="fk_numbering_tenant", ondelete="CASCADE"),
        sa.UniqueConstraint("tenant_id", "entity_type", name="uq_numbering_tenant_entity"),
        sa.CheckConstraint("padding_length BETWEEN 1 AND 16", name="ck_numbering_padding"),
        schema="tenant",
    )
    op.create_index("ix_numbering_configs_tenant_id", "numbering_configs", ["tenant_id"], schema="tenant")

    op.create_table(
        "tenant_memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", membership_status_enum, nullable=False, server_default="active"),
        sa.Column("all_branches", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_bootstrap_owner", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("membership_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_tenant_memberships"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.hospitals.id"], name="fk_tenant_memberships_tenant", ondelete="RESTRICT"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_tenant_memberships_tenant_id"),
        sa.CheckConstraint("membership_version >= 1", name="ck_membership_version_positive"),
        schema="tenant",
    )
    op.create_index("ix_tenant_memberships_tenant_id", "tenant_memberships", ["tenant_id"], schema="tenant")
    op.create_index("ix_tenant_memberships_user_id", "tenant_memberships", ["user_id"], schema="tenant")
    op.create_index("ix_tenant_memberships_active_user_uq", "tenant_memberships", ["tenant_id", "user_id"], unique=True, schema="tenant", postgresql_where=sa.text("status != 'removed'"))

    op.create_table(
        "branch_memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("branch_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_branch_memberships"),
        sa.ForeignKeyConstraint(["tenant_id", "membership_id"], ["tenant.tenant_memberships.tenant_id", "tenant.tenant_memberships.id"], name="fk_branch_memberships_membership", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id", "branch_id"], ["tenant.branches.tenant_id", "tenant.branches.id"], name="fk_branch_memberships_branch", ondelete="CASCADE"),
        sa.UniqueConstraint("membership_id", "branch_id", name="uq_branch_memberships_pair"),
        schema="tenant",
    )
    op.create_index("ix_branch_memberships_tenant_id", "branch_memberships", ["tenant_id"], schema="tenant")
    op.create_index("ix_branch_memberships_membership_id", "branch_memberships", ["membership_id"], schema="tenant")
    op.create_index("ix_branch_memberships_branch_id", "branch_memberships", ["branch_id"], schema="tenant")

    op.create_table(
        "onboarding_idempotency",
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("request_hash", sa.String(64), nullable=False),
        sa.Column("hospital_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("response_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("idempotency_key", name="pk_onboarding_idempotency"),
        schema="tenant",
    )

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
        sa.PrimaryKeyConstraint("id", name="pk_outbox_events"),
        schema="tenant",
    )
    op.create_index("ix_tenant_outbox_event_id", "outbox_events", ["event_id"], unique=True, schema="tenant")
    op.create_index("ix_tenant_outbox_status", "outbox_events", ["status"], schema="tenant")
    op.create_index("ix_tenant_outbox_next_attempt", "outbox_events", ["next_attempt_at"], schema="tenant")

    op.create_table(
        "processed_events",
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_name", sa.String(128), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.PrimaryKeyConstraint("event_id", name="pk_processed_events"),
        schema="tenant",
    )

    # Hardened fail-closed Row-Level Security (FORCE ROW LEVEL SECURITY)
    # Tables strictly scoped to a selected tenant (cannot be read/written in cross-tenant discovery)
    _STRICT_TENANT_TABLES = (
        "departments",
        "buildings",
        "floors",
        "wards",
        "rooms",
        "numbering_configs",
    )
    for tbl in _STRICT_TENANT_TABLES:
        op.execute(f'ALTER TABLE tenant."{tbl}" ENABLE ROW LEVEL SECURITY;')
        op.execute(f'ALTER TABLE tenant."{tbl}" FORCE ROW LEVEL SECURITY;')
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
        CREATE OR REPLACE FUNCTION tenant.user_has_active_membership(target_tenant UUID, target_user UUID)
        RETURNS BOOLEAN AS $$
        BEGIN
            IF target_user IS NULL OR target_tenant IS NULL THEN
                RETURN FALSE;
            END IF;
            RETURN EXISTS (
                SELECT 1 FROM tenant.tenant_memberships m
                WHERE m.tenant_id = target_tenant
                  AND m.user_id = target_user
                  AND m.status = 'active'
            );
        END;
        $$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = tenant, pg_temp;
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION tenant.user_owns_membership(target_membership UUID, target_user UUID)
        RETURNS BOOLEAN AS $$
        BEGIN
            IF target_user IS NULL OR target_membership IS NULL THEN
                RETURN FALSE;
            END IF;
            RETURN EXISTS (
                SELECT 1 FROM tenant.tenant_memberships m
                WHERE m.id = target_membership
                  AND m.user_id = target_user
                  AND m.status = 'active'
            );
        END;
        $$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = tenant, pg_temp;
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION tenant.user_can_view_branch(target_tenant UUID, target_branch UUID, target_user UUID)
        RETURNS BOOLEAN AS $$
        BEGIN
            IF target_user IS NULL OR target_tenant IS NULL OR target_branch IS NULL THEN
                RETURN FALSE;
            END IF;
            RETURN EXISTS (
                SELECT 1 FROM tenant.tenant_memberships m
                WHERE m.tenant_id = target_tenant
                  AND m.user_id = target_user
                  AND m.status = 'active'
                  AND (
                      m.all_branches IS TRUE
                      OR EXISTS (
                          SELECT 1 FROM tenant.branch_memberships bm
                          WHERE bm.membership_id = m.id
                            AND bm.tenant_id = m.tenant_id
                            AND bm.branch_id = target_branch
                      )
                  )
            );
        END;
        $$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = tenant, pg_temp;
        """
    )

    op.execute('ALTER TABLE tenant.branches ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE tenant.branches FORCE ROW LEVEL SECURITY;')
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

    op.execute('ALTER TABLE tenant.branch_memberships ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE tenant.branch_memberships FORCE ROW LEVEL SECURITY;')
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

    # tenant.tenant_memberships: user discovery strictly when no tenant selected; full tenant scope once selected
    op.execute('ALTER TABLE tenant.tenant_memberships ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE tenant.tenant_memberships FORCE ROW LEVEL SECURITY;')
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

    op.execute('ALTER TABLE tenant.hospitals ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE tenant.hospitals FORCE ROW LEVEL SECURITY;')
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

    op.execute('ALTER TABLE tenant.onboarding_idempotency ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE tenant.onboarding_idempotency FORCE ROW LEVEL SECURITY;')
    op.execute(
        """
        CREATE POLICY onboarding_idempotency_internal_only ON tenant.onboarding_idempotency
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    op.execute('ALTER TABLE tenant.outbox_events ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE tenant.outbox_events FORCE ROW LEVEL SECURITY;')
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

    op.execute('ALTER TABLE tenant.processed_events ENABLE ROW LEVEL SECURITY;')
    op.execute('ALTER TABLE tenant.processed_events FORCE ROW LEVEL SECURITY;')
    op.execute(
        """
        CREATE POLICY processed_events_internal_only ON tenant.processed_events
        USING (NULLIF(current_setting('app.internal_service', true), '') = 'true')
        WITH CHECK (NULLIF(current_setting('app.internal_service', true), '') = 'true');
        """
    )

    # Create and restrict runtime role `svc_tenant` (non-owner, NOSUPERUSER, NOBYPASSRLS).
    from services.tenant.config import get_tenant_settings

    tenant_settings = get_tenant_settings()
    raw_password = tenant_settings.TENANT_DB_PASSWORD or os.environ.get("TENANT_DB_PASSWORD", "")
    role_password = raw_password.replace("'", "''")
    password_clause = f"WITH LOGIN PASSWORD '{role_password}'" if role_password else "WITH LOGIN"
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_tenant') THEN
                CREATE ROLE svc_tenant {password_clause} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            ELSE
                ALTER ROLE svc_tenant {password_clause} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            END IF;
        END
        $$;
        """
    )
    op.execute("REVOKE ALL ON SCHEMA public FROM svc_tenant;")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'base') THEN
                EXECUTE 'REVOKE ALL ON SCHEMA base FROM svc_tenant';
            END IF;
            IF EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'auth') THEN
                EXECUTE 'REVOKE ALL ON SCHEMA auth FROM svc_tenant';
            END IF;
        END
        $$;
        """
    )
    op.execute("GRANT USAGE ON SCHEMA tenant TO svc_tenant;")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenant TO svc_tenant;")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tenant TO svc_tenant;")
    op.execute("GRANT EXECUTE ON FUNCTION tenant.user_has_active_membership(UUID, UUID) TO svc_tenant;")
    op.execute("GRANT EXECUTE ON FUNCTION tenant.user_owns_membership(UUID, UUID) TO svc_tenant;")
    op.execute("GRANT EXECUTE ON FUNCTION tenant.user_can_view_branch(UUID, UUID, UUID) TO svc_tenant;")
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA tenant GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO svc_tenant;")


def downgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_tenant') THEN
                REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA tenant FROM svc_tenant;
                REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA tenant FROM svc_tenant;
                REVOKE USAGE ON SCHEMA tenant FROM svc_tenant;
            END IF;
        END
        $$;
        """
    )
    op.drop_table("processed_events", schema="tenant")
    op.drop_table("outbox_events", schema="tenant")
    op.drop_table("onboarding_idempotency", schema="tenant")
    op.drop_table("branch_memberships", schema="tenant")
    op.drop_table("tenant_memberships", schema="tenant")
    op.drop_table("numbering_configs", schema="tenant")
    op.drop_table("rooms", schema="tenant")
    op.execute("DROP TRIGGER IF EXISTS trg_wards_department_branch_match ON tenant.wards;")
    op.execute("DROP FUNCTION IF EXISTS tenant.enforce_ward_department_branch();")
    op.drop_table("wards", schema="tenant")
    op.drop_table("floors", schema="tenant")
    op.drop_table("buildings", schema="tenant")
    op.execute("DROP TRIGGER IF EXISTS trg_departments_branch_update_guard ON tenant.departments;")
    op.execute("DROP FUNCTION IF EXISTS tenant.prevent_department_branch_mismatch();")
    op.drop_table("departments", schema="tenant")
    op.drop_table("branches", schema="tenant")
    op.drop_table("hospitals", schema="tenant")
    op.execute("DROP FUNCTION IF EXISTS tenant.user_can_view_branch(UUID, UUID, UUID);")
    op.execute("DROP FUNCTION IF EXISTS tenant.user_owns_membership(UUID, UUID);")
    op.execute("DROP FUNCTION IF EXISTS tenant.user_has_active_membership(UUID, UUID);")
    op.execute("DROP TYPE IF EXISTS tenant.membership_status;")
    op.execute("DROP TYPE IF EXISTS tenant.department_type;")
    op.execute("DROP TYPE IF EXISTS tenant.branch_status;")
    op.execute("DROP TYPE IF EXISTS tenant.branch_type;")
    op.execute("DROP TYPE IF EXISTS tenant.tenant_status;")
