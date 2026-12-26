"""Seed Module 4 (`platform`) permissions and platform operator roles into `authorization`.

Revision ID: 0006_authz_platform_permissions
Revises: 0005_authz_dlq_replay_ledger
Create Date: 2026-12-22 01:05:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from services.authorization.seed import (
    PLATFORM_EXTENDED_PERMISSIONS,
    PLATFORM_EXTENDED_ROLE_PERMISSIONS,
    perm_uuid,
    role_perm_uuid,
    role_uuid,
)

revision: str = "0006_authz_platform_permissions"
down_revision: str | Sequence[str] | None = "0005_authz_dlq_replay_ledger"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_PLATFORM_ROLES: tuple[tuple[str, str, str], ...] = (
    ("platform_ops", "Platform Operations", "Platform hospital lifecycle, entitlements, and quota governance"),
    ("platform_billing_admin", "Platform Billing Admin", "SaaS plans, invoices, and administrative ledger management"),
    ("platform_support_readonly", "Platform Support Read-Only", "Read-only cross-tenant control plane support"),
)


def upgrade() -> None:
    conn = op.get_bind()
    for p in PLATFORM_EXTENDED_PERMISSIONS:
        conn.execute(
            sa.text(
                """
                INSERT INTO "authorization".permissions
                    (id, tenant_id, code, module, resource, action, description,
                     is_system, is_inheritable, is_platform_only, requires_mfa, is_sensitive, break_glass_eligible)
                VALUES
                    (:id, NULL, :code, :module, :resource, :action, :description,
                     true, :is_inheritable, :is_platform_only, :requires_mfa, :is_sensitive, :break_glass_eligible)
                ON CONFLICT (id) DO NOTHING
                """
            ),
            {
                "id": perm_uuid(p.code),
                "code": p.code,
                "module": p.module,
                "resource": p.resource,
                "action": p.action,
                "description": p.description,
                "is_inheritable": p.is_inheritable,
                "is_platform_only": p.is_platform_only,
                "requires_mfa": p.requires_mfa,
                "is_sensitive": p.is_sensitive,
                "break_glass_eligible": p.break_glass_eligible,
            },
        )

    for code, name, desc in _NEW_PLATFORM_ROLES:
        conn.execute(
            sa.text(
                """
                INSERT INTO "authorization".roles
                    (id, tenant_id, code, name, description, role_category, status, is_immutable, is_tenant_template)
                VALUES
                    (:id, NULL, :code, :name, :description, 'platform', 'active', true, false)
                ON CONFLICT (id) DO NOTHING
                """
            ),
            {"id": role_uuid(code), "code": code, "name": name, "description": desc},
        )

    for rc, perms in PLATFORM_EXTENDED_ROLE_PERMISSIONS.items():
        for pc in perms:
            conn.execute(
                sa.text(
                    """
                    INSERT INTO "authorization".role_permissions
                        (id, tenant_id, role_id, permission_id)
                    VALUES
                        (:id, NULL, :role_id, :permission_id)
                    ON CONFLICT (id) DO NOTHING
                    """
                ),
                {
                    "id": role_perm_uuid(rc, pc),
                    "role_id": role_uuid(rc),
                    "permission_id": perm_uuid(pc),
                },
            )


def downgrade() -> None:
    conn = op.get_bind()
    for rc, perms in PLATFORM_EXTENDED_ROLE_PERMISSIONS.items():
        for pc in perms:
            conn.execute(
                sa.text('DELETE FROM "authorization".role_permissions WHERE id = :id'),
                {"id": role_perm_uuid(rc, pc)},
            )
    for code, _, _ in _NEW_PLATFORM_ROLES:
        conn.execute(
            sa.text('DELETE FROM "authorization".roles WHERE id = :id'),
            {"id": role_uuid(code)},
        )
    for p in PLATFORM_EXTENDED_PERMISSIONS:
        conn.execute(
            sa.text('DELETE FROM "authorization".permissions WHERE id = :id'),
            {"id": perm_uuid(p.code)},
        )
