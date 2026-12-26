"""Create initial `platform` schema, 18 tables, append-only ledger triggers, dual roles, and FORCE RLS.

Revision ID: 0001_initial_platform_schema
Revises:
Create Date: 2026-12-22 01:30:00
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from uuid import NAMESPACE_DNS, uuid5

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_platform_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ALL_TABLES: tuple[str, ...] = (
    "platform_operators",
    "platform_settings",
    "platform_setting_history",
    "subscription_plans",
    "plan_entitlements",
    "feature_flags",
    "onboarding_workflows",
    "hospital_directory",
    "hospital_subscriptions",
    "subscription_invoices",
    "subscription_ledger_entries",
    "tenant_feature_overrides",
    "tenant_usage_counters",
    "usage_daily_snapshots",
    "platform_audit_logs",
    "outbox_events",
    "processed_events",
    "dlq_replay_states",
)

_IMMUTABLE_TABLES: tuple[str, ...] = (
    "platform_setting_history",
    "subscription_ledger_entries",
    "platform_audit_logs",
)

_RUNTIME_MUTABLE_TABLES: tuple[str, ...] = (
    "platform_operators",
    "platform_settings",
    "subscription_plans",
    "plan_entitlements",
    "feature_flags",
    "onboarding_workflows",
    "hospital_directory",
    "hospital_subscriptions",
    "subscription_invoices",
    "tenant_usage_counters",
    "usage_daily_snapshots",
)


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
        DECLARE
            rec RECORD;
        BEGIN
            FOR rec IN SELECT schema_name FROM information_schema.schemata
                     WHERE schema_name IN ('base', 'auth', 'tenant', 'authorization')
            LOOP
                EXECUTE format('REVOKE ALL ON SCHEMA %I FROM {role_name}', rec.schema_name);
            END LOOP;
        END
        $$;
        """
    )


def upgrade() -> None:
    op.execute('CREATE SCHEMA IF NOT EXISTS "platform"')

    # 1. platform_operators
    op.create_table(
        "platform_operators",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("auth_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("work_email_snapshot", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("operator_category", sa.String(length=32), nullable=False, server_default="platform_ops"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="active"),
        sa.Column("mfa_required", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("notes", sa.String(length=255), nullable=True),
        sa.Column("invited_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("suspended_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("suspended_reason", sa.String(length=255), nullable=True),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("request_hash", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_platform_operators"),
        sa.UniqueConstraint("idempotency_key", name="uq_platform_operators_idem"),
        schema="platform",
    )
    op.create_index("ix_platform_operators_status", "platform_operators", ["status"], schema="platform")
    op.create_index(
        "ix_platform_operators_auth_user_active_uq",
        "platform_operators",
        ["auth_user_id"],
        unique=True,
        schema="platform",
        postgresql_where=sa.text("deleted_at IS NULL"),
    )

    # 2. platform_settings
    op.create_table(
        "platform_settings",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("category", sa.String(length=48), nullable=False),
        sa.Column("value_type", sa.String(length=24), nullable=False),
        sa.Column("value_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("is_public", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_runtime_mutable", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_platform_settings"),
        sa.UniqueConstraint("key", name="uq_platform_settings_key"),
        schema="platform",
    )
    op.create_index("ix_platform_settings_category", "platform_settings", ["category"], schema="platform")

    # 3. platform_setting_history
    op.create_table(
        "platform_setting_history",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("setting_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("setting_key", sa.String(length=128), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("previous_value", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("new_value", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("changed_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["setting_id"], ["platform.platform_settings.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name="pk_platform_setting_history"),
        schema="platform",
    )
    op.create_index("ix_platform_setting_history_setting_id", "platform_setting_history", ["setting_id"], schema="platform")
    op.create_index("ix_platform_setting_history_key", "platform_setting_history", ["setting_key"], schema="platform")

    # 4. subscription_plans
    op.create_table(
        "subscription_plans",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(length=48), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("tier_rank", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("monthly_price_minor", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("annual_price_minor", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("currency_code", sa.String(length=3), nullable=False, server_default="INR"),
        sa.Column("default_max_branches", sa.Integer(), nullable=False, server_default="10"),
        sa.Column("default_max_users", sa.Integer(), nullable=False, server_default="500"),
        sa.Column("default_storage_gb", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("default_api_quota_monthly", sa.BigInteger(), nullable=False, server_default="1000000"),
        sa.Column("trial_days", sa.Integer(), nullable=False, server_default="14"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_public", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("monthly_price_minor >= 0", name="ck_plans_monthly_nonneg"),
        sa.CheckConstraint("annual_price_minor >= 0", name="ck_plans_annual_nonneg"),
        sa.CheckConstraint("default_max_branches >= 1", name="ck_plans_branches_pos"),
        sa.CheckConstraint("default_max_users >= 1", name="ck_plans_users_pos"),
        sa.CheckConstraint("default_storage_gb >= 1", name="ck_plans_storage_pos"),
        sa.CheckConstraint("default_api_quota_monthly >= 0", name="ck_plans_api_nonneg"),
        sa.CheckConstraint("trial_days >= 0", name="ck_plans_trial_nonneg"),
        sa.PrimaryKeyConstraint("id", name="pk_subscription_plans"),
        sa.UniqueConstraint("code", name="uq_subscription_plans_code"),
        schema="platform",
    )

    # 5. plan_entitlements
    op.create_table(
        "plan_entitlements",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("plan_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("feature_key", sa.String(length=128), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("quota_limit", sa.BigInteger(), nullable=True),
        sa.Column("metadata_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["plan_id"], ["platform.subscription_plans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name="pk_plan_entitlements"),
        sa.UniqueConstraint("plan_id", "feature_key", name="uq_plan_entitlements_plan_feature"),
        schema="platform",
    )

    # 6. feature_flags
    op.create_table(
        "feature_flags",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("default_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("kill_switch_active", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("rollout_percentage", sa.Integer(), nullable=False, server_default="100"),
        sa.Column("owner_service", sa.String(length=64), nullable=False, server_default="platform"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("rollout_percentage >= 0 AND rollout_percentage <= 100", name="ck_flags_rollout_pct"),
        sa.PrimaryKeyConstraint("id", name="pk_feature_flags"),
        sa.UniqueConstraint("key", name="uq_feature_flags_key"),
        schema="platform",
    )

    # 7. onboarding_workflows
    op.create_table(
        "onboarding_workflows",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_hash", sa.String(length=64), nullable=False),
        sa.Column("hospital_code", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="initiated"),
        sa.Column("current_step", sa.String(length=32), nullable=False, server_default="step_1_auth"),
        sa.Column("completed_steps", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("auth_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("primary_branch_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("subscription_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("failure_code", sa.String(length=64), nullable=True),
        sa.Column("failure_detail", sa.String(length=500), nullable=True),
        sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("initiated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("request_payload_summary", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("response_snapshot", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_onboarding_workflows"),
        sa.UniqueConstraint("idempotency_key", name="uq_onboarding_workflows_idem_key"),
        schema="platform",
    )
    op.create_index("ix_onboarding_workflows_code", "onboarding_workflows", ["hospital_code"], schema="platform")
    op.create_index("ix_onboarding_workflows_status", "onboarding_workflows", ["status"], schema="platform")

    # 8. hospital_directory
    op.create_table(
        "hospital_directory",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("country_code", sa.String(length=2), nullable=False, server_default="IN"),
        sa.Column("lifecycle_status", sa.String(length=24), nullable=False, server_default="active"),
        sa.Column("source_lifecycle_version", sa.BigInteger(), nullable=False, server_default="1"),
        sa.Column("entitlement_version", sa.BigInteger(), nullable=False, server_default="1"),
        sa.Column("authz_enforcement_mode", sa.String(length=32), nullable=False, server_default="bootstrap_only"),
        sa.Column("authz_rollout_version", sa.BigInteger(), nullable=False, server_default="1"),
        sa.Column("subscription_tier", sa.String(length=64), nullable=False, server_default="standard"),
        sa.Column("max_branches", sa.Integer(), nullable=False, server_default="10"),
        sa.Column("max_users", sa.Integer(), nullable=False, server_default="500"),
        sa.Column("license_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("primary_branch_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("source_lifecycle_version >= 0", name="ck_hdir_lver_nonneg"),
        sa.CheckConstraint("entitlement_version >= 1", name="ck_hdir_ever_pos"),
        sa.PrimaryKeyConstraint("tenant_id", name="pk_hospital_directory"),
        sa.UniqueConstraint("code", name="uq_hospital_directory_code"),
        schema="platform",
    )
    op.create_index("ix_hospital_directory_status", "hospital_directory", ["lifecycle_status"], schema="platform")

    # 9. hospital_subscriptions
    op.create_table(
        "hospital_subscriptions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("plan_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="active"),
        sa.Column("billing_cycle", sa.String(length=16), nullable=False, server_default="monthly"),
        sa.Column("currency_code", sa.String(length=3), nullable=False, server_default="INR"),
        sa.Column("contracted_price_minor", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("custom_max_branches", sa.Integer(), nullable=True),
        sa.Column("custom_max_users", sa.Integer(), nullable=True),
        sa.Column("trial_ends_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("current_period_start", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("current_period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("grace_ends_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("auto_renew", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("cancel_at_period_end", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("pending_plan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("contracted_price_minor >= 0", name="ck_hsub_price_nonneg"),
        sa.CheckConstraint("version >= 1", name="ck_hsub_version_pos"),
        sa.ForeignKeyConstraint(["plan_id"], ["platform.subscription_plans.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name="pk_hospital_subscriptions"),
        schema="platform",
    )
    op.create_index("ix_hospital_subscriptions_tenant_id", "hospital_subscriptions", ["tenant_id"], schema="platform")
    op.create_index("ix_hospital_subscriptions_status", "hospital_subscriptions", ["status"], schema="platform")
    op.create_index(
        "ix_hospital_subscriptions_active_tenant_uq",
        "hospital_subscriptions",
        ["tenant_id"],
        unique=True,
        schema="platform",
        postgresql_where=sa.text("status NOT IN ('cancelled', 'expired')"),
    )

    # 10. subscription_invoices
    op.create_table(
        "subscription_invoices",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("invoice_number", sa.String(length=48), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_hash", sa.String(length=64), nullable=False),
        sa.Column("subscription_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column("currency_code", sa.String(length=3), nullable=False, server_default="INR"),
        sa.Column("subtotal_minor", sa.BigInteger(), nullable=False),
        sa.Column("discount_minor", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("tax_minor", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("total_minor", sa.BigInteger(), nullable=False),
        sa.Column("amount_paid_minor", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("paid_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("issued_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("subtotal_minor >= 0", name="ck_inv_subtotal_nonneg"),
        sa.CheckConstraint("discount_minor >= 0 AND discount_minor <= subtotal_minor", name="ck_inv_discount_bounds"),
        sa.CheckConstraint("tax_minor >= 0", name="ck_inv_tax_nonneg"),
        sa.CheckConstraint("total_minor = subtotal_minor - discount_minor + tax_minor", name="ck_inv_total_math"),
        sa.CheckConstraint("amount_paid_minor >= 0 AND amount_paid_minor <= total_minor", name="ck_inv_paid_bounds"),
        sa.ForeignKeyConstraint(["subscription_id"], ["platform.hospital_subscriptions.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name="pk_subscription_invoices"),
        sa.UniqueConstraint("invoice_number", name="uq_subscription_invoices_number"),
        sa.UniqueConstraint("idempotency_key", name="uq_subscription_invoices_idem"),
        schema="platform",
    )
    op.create_index("ix_subscription_invoices_sub_id", "subscription_invoices", ["subscription_id"], schema="platform")
    op.create_index("ix_subscription_invoices_tenant_id", "subscription_invoices", ["tenant_id"], schema="platform")
    op.create_index("ix_subscription_invoices_status", "subscription_invoices", ["status"], schema="platform")

    # 11. subscription_ledger_entries (immutable)
    op.create_table(
        "subscription_ledger_entries",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_hash", sa.String(length=64), nullable=False),
        sa.Column("invoice_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("subscription_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_ledger_entry_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entry_type", sa.String(length=24), nullable=False),
        sa.Column("settlement_source", sa.String(length=32), nullable=False, server_default="admin_manual"),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency_code", sa.String(length=3), nullable=False),
        sa.Column("payment_reference", sa.String(length=128), nullable=True),
        sa.Column("recorded_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("notes", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("amount_minor > 0", name="ck_ledger_amount_pos"),
        sa.ForeignKeyConstraint(["invoice_id"], ["platform.subscription_invoices.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["subscription_id"], ["platform.hospital_subscriptions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_ledger_entry_id"], ["platform.subscription_ledger_entries.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name="pk_subscription_ledger_entries"),
        sa.UniqueConstraint("idempotency_key", name="uq_ledger_idempotency_key"),
        schema="platform",
    )
    op.create_index("ix_ledger_invoice_id", "subscription_ledger_entries", ["invoice_id"], schema="platform")
    op.create_index("ix_ledger_sub_id", "subscription_ledger_entries", ["subscription_id"], schema="platform")
    op.create_index("ix_ledger_tenant_id", "subscription_ledger_entries", ["tenant_id"], schema="platform")
    op.create_index(
        "ix_ledger_currency_ref_uq",
        "subscription_ledger_entries",
        ["currency_code", "payment_reference"],
        unique=True,
        schema="platform",
        postgresql_where=sa.text("payment_reference IS NOT NULL"),
    )

    # 12. tenant_feature_overrides
    op.create_table(
        "tenant_feature_overrides",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("flag_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("quota_override", sa.BigInteger(), nullable=True),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("granted_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["flag_id"], ["platform.feature_flags.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name="pk_tenant_feature_overrides"),
        sa.UniqueConstraint("tenant_id", "flag_id", name="uq_tenant_feature_overrides_tenant_flag"),
        schema="platform",
    )
    op.create_index("ix_tenant_feature_overrides_tenant", "tenant_feature_overrides", ["tenant_id"], schema="platform")

    # 13. tenant_usage_counters
    op.create_table(
        "tenant_usage_counters",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("metric_key", sa.String(length=64), nullable=False),
        sa.Column("period_key", sa.String(length=16), nullable=False, server_default="current"),
        sa.Column("current_value", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("quota_limit", sa.BigInteger(), nullable=True),
        sa.Column("last_warned_pct", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("reconciled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("current_value >= 0", name="ck_usage_nonneg"),
        sa.PrimaryKeyConstraint("id", name="pk_tenant_usage_counters"),
        sa.UniqueConstraint("tenant_id", "metric_key", "period_key", name="uq_usage_tenant_metric_period"),
        schema="platform",
    )
    op.create_index("ix_tenant_usage_counters_tenant", "tenant_usage_counters", ["tenant_id"], schema="platform")

    # 14. usage_daily_snapshots
    op.create_table(
        "usage_daily_snapshots",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("snapshot_date", sa.Date(), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("metric_key", sa.String(length=64), nullable=False),
        sa.Column("value", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("quota_limit", sa.BigInteger(), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_usage_daily_snapshots"),
        sa.UniqueConstraint("snapshot_date", "tenant_id", "metric_key", name="uq_usage_daily_snap"),
        schema="platform",
    )
    op.create_index("ix_usage_daily_snapshots_tenant", "usage_daily_snapshots", ["tenant_id"], schema="platform")

    # 15. platform_audit_logs (immutable)
    op.create_table(
        "platform_audit_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=True),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_session_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_service", sa.String(length=64), nullable=False, server_default="platform"),
        sa.Column("action", sa.String(length=96), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=64), nullable=True),
        sa.Column("target_tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("outcome", sa.String(length=16), nullable=False, server_default="success"),
        sa.Column("before_state", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("after_state", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("ip_hash", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_platform_audit_logs"),
        schema="platform",
    )
    op.create_index("ix_platform_audit_logs_corr", "platform_audit_logs", ["correlation_id"], schema="platform")
    op.create_index("ix_platform_audit_logs_actor", "platform_audit_logs", ["actor_user_id"], schema="platform")
    op.create_index("ix_platform_audit_logs_action", "platform_audit_logs", ["action"], schema="platform")
    op.create_index("ix_platform_audit_logs_tenant", "platform_audit_logs", ["target_tenant_id"], schema="platform")
    op.create_index("ix_platform_audit_logs_created", "platform_audit_logs", ["created_at"], schema="platform")

    # 16. outbox_events
    op.create_table(
        "outbox_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_name", sa.String(length=128), nullable=False),
        sa.Column("event_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("routing_key", sa.String(length=128), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=True),
        sa.Column("causation_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="pending"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_outbox_events"),
        sa.UniqueConstraint("event_id", name="uq_platform_outbox_event_id"),
        schema="platform",
    )
    op.create_index("ix_platform_outbox_status", "outbox_events", ["status"], schema="platform")
    op.create_index("ix_platform_outbox_next_attempt", "outbox_events", ["next_attempt_at"], schema="platform")

    # 17. processed_events
    op.create_table(
        "processed_events",
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_name", sa.String(length=128), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("event_id", name="pk_platform_processed_events"),
        schema="platform",
    )

    # 18. dlq_replay_states
    op.create_table(
        "dlq_replay_states",
        sa.Column("queue_name", sa.String(length=160), nullable=False),
        sa.Column("message_key", sa.String(length=255), nullable=False),
        sa.Column("replay_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_replayed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("quarantined_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("quarantine_reason", sa.String(length=128), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("queue_name", "message_key", name="pk_platform_dlq_replay_states"),
        schema="platform",
    )

    # Reference subscription plans (`trial`, `standard`, `enterprise`) with zero mock hospital data
    conn = op.get_bind()
    for code, name, rank, m_price, a_price, branches, users, trial in (
        ("trial", "Trial Tier", 1, 0, 0, 2, 50, 14),
        ("standard", "Standard Hospital Tier", 2, 2500000, 25000000, 10, 500, 14),
        ("enterprise", "Enterprise Multi-Branch Tier", 3, 7500000, 75000000, 100, 10000, 0),
    ):
        conn.execute(
            sa.text(
                """
                INSERT INTO platform.subscription_plans
                    (id, code, name, description, tier_rank, monthly_price_minor, annual_price_minor,
                     currency_code, default_max_branches, default_max_users, default_storage_gb,
                     default_api_quota_monthly, trial_days, is_active, is_public)
                VALUES
                    (:id, :code, :name, :desc, :rank, :m_price, :a_price,
                     'INR', :branches, :users, 50, 1000000, :trial, true, true)
                ON CONFLICT (code) DO NOTHING
                """
            ),
            {
                "id": uuid5(NAMESPACE_DNS, f"uhms.platform.plan.{code}"),
                "code": code,
                "name": name,
                "desc": f"{name} reference SaaS plan",
                "rank": rank,
                "m_price": m_price,
                "a_price": a_price,
                "branches": branches,
                "users": users,
                "trial": trial,
            },
        )

    # Append-only trigger protecting immutable tables across ALL roles
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform.prevent_immutable_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'Table %.% is immutable and cannot be updated or deleted.', TG_TABLE_SCHEMA, TG_TABLE_NAME
                USING ERRCODE = '42501';
        END;
        $$;
        """
    )
    for tbl in _IMMUTABLE_TABLES:
        op.execute(
            f"""
            CREATE TRIGGER trg_{tbl}_immutable
            BEFORE UPDATE OR DELETE ON platform."{tbl}"
            FOR EACH ROW
            EXECUTE FUNCTION platform.prevent_immutable_mutation();
            """
        )

    # Separate non-owner restricted roles: `svc_platform_runtime` & `svc_platform_internal`
    from services.platform.config import get_platform_settings

    cfg = get_platform_settings()
    rt_pw = cfg.PLATFORM_RUNTIME_DB_PASSWORD or os.environ.get("PLATFORM_RUNTIME_DB_PASSWORD", "")
    int_pw = cfg.PLATFORM_INTERNAL_DB_PASSWORD or os.environ.get("PLATFORM_INTERNAL_DB_PASSWORD", "")
    _create_or_update_role("svc_platform_runtime", rt_pw)
    _create_or_update_role("svc_platform_internal", int_pw)
    _revoke_unrelated_schemas("svc_platform_runtime")
    _revoke_unrelated_schemas("svc_platform_internal")

    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA platform FROM PUBLIC;")
    op.execute("GRANT USAGE ON SCHEMA platform TO svc_platform_runtime;")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA platform TO svc_platform_runtime;")
    op.execute("GRANT USAGE ON SCHEMA platform TO svc_platform_internal;")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA platform TO svc_platform_internal;")

    # Least-privilege table grants
    for tbl in _RUNTIME_MUTABLE_TABLES:
        op.execute(f'GRANT SELECT, INSERT, UPDATE ON platform."{tbl}" TO svc_platform_runtime;')
        op.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON platform."{tbl}" TO svc_platform_internal;')

    op.execute('GRANT SELECT, INSERT, UPDATE, DELETE ON platform."tenant_feature_overrides" TO svc_platform_runtime;')
    op.execute('GRANT SELECT, INSERT, UPDATE, DELETE ON platform."tenant_feature_overrides" TO svc_platform_internal;')

    for tbl in _IMMUTABLE_TABLES:
        op.execute(f'GRANT SELECT, INSERT ON platform."{tbl}" TO svc_platform_runtime;')
        op.execute(f'GRANT SELECT, INSERT ON platform."{tbl}" TO svc_platform_internal;')

    op.execute('GRANT INSERT ON platform."outbox_events" TO svc_platform_runtime;')
    op.execute('GRANT SELECT, INSERT, UPDATE, DELETE ON platform."outbox_events" TO svc_platform_internal;')

    op.execute('REVOKE ALL PRIVILEGES ON platform."processed_events", platform."dlq_replay_states" FROM svc_platform_runtime;')
    op.execute('GRANT SELECT, INSERT, UPDATE, DELETE ON platform."processed_events", platform."dlq_replay_states" TO svc_platform_internal;')

    # Strict `ENABLE + FORCE ROW LEVEL SECURITY` on all 18 tables
    _runtime_guard = (
        "NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL "
        "AND NULLIF(current_setting('app.current_user_id', true), '') IS NOT NULL"
    )
    _internal_guard = "NULLIF(current_setting('app.internal_service', true), '') = 'true'"

    for tbl in _ALL_TABLES:
        op.execute(f'ALTER TABLE platform."{tbl}" ENABLE ROW LEVEL SECURITY;')
        op.execute(f'ALTER TABLE platform."{tbl}" FORCE ROW LEVEL SECURITY;')

    for tbl in (*_RUNTIME_MUTABLE_TABLES, "tenant_feature_overrides"):
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_isolation ON platform."{tbl}"
            FOR ALL TO svc_platform_runtime
            USING ({_runtime_guard})
            WITH CHECK ({_runtime_guard});
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_internal_isolation ON platform."{tbl}"
            FOR ALL TO svc_platform_internal
            USING ({_internal_guard})
            WITH CHECK ({_internal_guard});
            """
        )

    for tbl in _IMMUTABLE_TABLES:
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_select ON platform."{tbl}"
            FOR SELECT TO svc_platform_runtime
            USING ({_runtime_guard});
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_runtime_insert ON platform."{tbl}"
            FOR INSERT TO svc_platform_runtime
            WITH CHECK ({_runtime_guard});
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_internal_select ON platform."{tbl}"
            FOR SELECT TO svc_platform_internal
            USING ({_internal_guard});
            """
        )
        op.execute(
            f"""
            CREATE POLICY {tbl}_internal_insert ON platform."{tbl}"
            FOR INSERT TO svc_platform_internal
            WITH CHECK ({_internal_guard});
            """
        )

    op.execute(
        f"""
        CREATE POLICY outbox_events_runtime_insert ON platform.outbox_events
        FOR INSERT TO svc_platform_runtime
        WITH CHECK ({_runtime_guard});
        """
    )
    op.execute(
        f"""
        CREATE POLICY outbox_events_internal_isolation ON platform.outbox_events
        FOR ALL TO svc_platform_internal
        USING ({_internal_guard})
        WITH CHECK ({_internal_guard});
        """
    )
    for tbl in ("processed_events", "dlq_replay_states"):
        op.execute(
            f"""
            CREATE POLICY {tbl}_internal_isolation ON platform."{tbl}"
            FOR ALL TO svc_platform_internal
            USING ({_internal_guard})
            WITH CHECK ({_internal_guard});
            """
        )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_platform_runtime') THEN
                REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA platform FROM svc_platform_runtime;
                REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA platform FROM svc_platform_runtime;
                REVOKE USAGE ON SCHEMA platform FROM svc_platform_runtime;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_platform_internal') THEN
                REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA platform FROM svc_platform_internal;
                REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA platform FROM svc_platform_internal;
                REVOKE USAGE ON SCHEMA platform FROM svc_platform_internal;
            END IF;
        END
        $$;
        """
    )
    for tbl in _IMMUTABLE_TABLES:
        op.execute(f'DROP TRIGGER IF EXISTS trg_{tbl}_immutable ON platform."{tbl}";')
    op.execute("DROP FUNCTION IF EXISTS platform.prevent_immutable_mutation();")

    for tbl in reversed(_ALL_TABLES):
        op.drop_table(tbl, schema="platform")
