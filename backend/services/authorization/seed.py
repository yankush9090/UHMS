"""Deterministic system permission catalogue, curated `hospital_owner` allowlist, and SoD seeds."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import NAMESPACE_DNS, UUID, uuid5


def perm_uuid(code: str) -> UUID:
    return uuid5(NAMESPACE_DNS, f"uhms.authz.perm.{code}")


def role_uuid(code: str) -> UUID:
    return uuid5(NAMESPACE_DNS, f"uhms.authz.role.{code}")


def role_perm_uuid(role_code: str, perm_code: str) -> UUID:
    return uuid5(NAMESPACE_DNS, f"uhms.authz.rp.{role_code}.{perm_code}")


def sod_uuid(code: str) -> UUID:
    return uuid5(NAMESPACE_DNS, f"uhms.authz.sod.{code}")


@dataclass(frozen=True)
class SeedPermission:
    code: str
    description: str
    is_inheritable: bool = True
    is_platform_only: bool = False
    requires_mfa: bool = False
    is_sensitive: bool = False
    break_glass_eligible: bool = False

    @property
    def module(self) -> str:
        return self.code.split(":", 2)[0]

    @property
    def resource(self) -> str:
        return self.code.split(":", 2)[1]

    @property
    def action(self) -> str:
        return self.code.split(":", 2)[2]


SYSTEM_PERMISSIONS: tuple[SeedPermission, ...] = (
    # Platform-only (STRICTLY excluded from hospital_owner)
    SeedPermission("platform:rbac:manage", "Manage platform roles and assignments", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:hospital:provision", "Provision new hospital tenants", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:hospital:lifecycle", "Suspend or archive hospital tenants", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    # Tenant administration (curated hospital_owner governance)
    SeedPermission("tenant:hospital:read", "View current hospital profile"),
    SeedPermission("tenant:hospital:update", "Update current hospital profile settings", is_sensitive=True),
    SeedPermission("tenant:branch:read", "View hospital branches"),
    SeedPermission("tenant:branch:create", "Create new hospital branches", is_sensitive=True),
    SeedPermission("tenant:branch:update", "Update or deactivate hospital branches", is_sensitive=True),
    SeedPermission("tenant:department:read", "View hospital departments"),
    SeedPermission("tenant:department:create", "Create hospital departments"),
    SeedPermission("tenant:department:update", "Update hospital departments"),
    SeedPermission("tenant:facility:read", "View buildings, floors, wards, and rooms"),
    SeedPermission("tenant:facility:manage", "Create or manage buildings, floors, wards, and rooms"),
    SeedPermission("tenant:numbering:read", "View numbering configuration rules"),
    SeedPermission("tenant:numbering:manage", "Configure hospital numbering formats"),
    SeedPermission("tenant:membership:read", "View hospital user memberships"),
    SeedPermission("tenant:membership:grant", "Invite or add users to hospital", is_sensitive=True),
    SeedPermission("tenant:membership:update", "Update hospital user membership scope/status", is_sensitive=True),
    SeedPermission("tenant:membership:revoke", "Suspend or remove hospital user membership", is_sensitive=True),
    # Authorization PAP & audit (tenant governance)
    SeedPermission("authorization:permission:read", "Read permission catalogue"),
    SeedPermission("authorization:permission:create", "Create custom tenant-namespaced permissions", is_sensitive=True),
    SeedPermission("authorization:permission:sync", "Internal service permission sync", is_inheritable=False, is_platform_only=True),
    SeedPermission("authorization:role:read", "View roles and hierarchy"),
    SeedPermission("authorization:role:create", "Create custom/hospital/branch roles", is_sensitive=True),
    SeedPermission("authorization:role:update", "Update mutable tenant roles", is_sensitive=True),
    SeedPermission("authorization:role:delete", "Archive unused tenant roles", is_sensitive=True),
    SeedPermission("authorization:assignment:read", "View role assignments"),
    SeedPermission("authorization:assignment:grant", "Grant tenant/branch/department role assignments", is_sensitive=True),
    SeedPermission("authorization:assignment:update", "Update assignment window or status", is_sensitive=True),
    SeedPermission("authorization:assignment:revoke", "Revoke role assignments", is_sensitive=True),
    SeedPermission("authorization:policy:read", "View ABAC and SoD policies"),
    SeedPermission("authorization:policy:manage", "Manage tenant ABAC policies", is_sensitive=True),
    SeedPermission("authorization:sod_rule:read", "View Separation of Duties rules"),
    SeedPermission("authorization:sod_rule:manage", "Manage additive tenant SoD rules", is_sensitive=True),
    SeedPermission("authorization:break_glass:activate", "Activate emergency clinical break-glass override", is_inheritable=False, is_sensitive=True),
    SeedPermission("authorization:break_glass:review", "Review and close break-glass emergency sessions", is_inheritable=False, is_sensitive=True),
    SeedPermission("authorization:decision_log:read", "Read PHI-free authorization decision audit logs", is_sensitive=True),
    # Future domain service baseline permissions (used for RBAC/ABAC, SoD, Break-Glass, MFA tests)
    SeedPermission("patient:record:read", "Read patient demographics/summary", is_sensitive=True, break_glass_eligible=True),
    SeedPermission("patient:record:export", "Export patient records (never break-glass)", is_sensitive=True),
    SeedPermission("emr:clinical_note:read", "Read clinical SOAP notes", is_sensitive=True, break_glass_eligible=True),
    SeedPermission("emr:clinical_note:create", "Create clinical SOAP notes"),
    SeedPermission("emr:clinical_note:approve", "Sign off and lock clinical notes", is_sensitive=True),
    SeedPermission("clinical_orders:emergency:create", "Place emergency clinical order during break-glass", is_sensitive=True, break_glass_eligible=True),
    SeedPermission("pharmacy:dispensation:create", "Create medication dispensation"),
    SeedPermission("pharmacy:dispensation:approve", "Approve medication dispensation", is_sensitive=True),
    SeedPermission("billing:invoice:create", "Create billing invoice"),
    SeedPermission("billing:invoice:approve", "Finalize/approve billing invoice", is_sensitive=True),
    SeedPermission("billing:refund:approve", "Approve financial refund", is_sensitive=True, requires_mfa=True),
)

# Strictly curated allowlist for `hospital_owner` (excludes platform:*, break_glass:activate, clinical sign-off/dispense)
HOSPITAL_OWNER_ALLOWLIST: tuple[str, ...] = (
    "tenant:hospital:read",
    "tenant:hospital:update",
    "tenant:branch:read",
    "tenant:branch:create",
    "tenant:branch:update",
    "tenant:department:read",
    "tenant:department:create",
    "tenant:department:update",
    "tenant:facility:read",
    "tenant:facility:manage",
    "tenant:numbering:read",
    "tenant:numbering:manage",
    "tenant:membership:read",
    "tenant:membership:grant",
    "tenant:membership:update",
    "tenant:membership:revoke",
    "authorization:permission:read",
    "authorization:permission:create",
    "authorization:role:read",
    "authorization:role:create",
    "authorization:role:update",
    "authorization:role:delete",
    "authorization:assignment:read",
    "authorization:assignment:grant",
    "authorization:assignment:update",
    "authorization:assignment:revoke",
    "authorization:policy:read",
    "authorization:policy:manage",
    "authorization:sod_rule:read",
    "authorization:sod_rule:manage",
    "authorization:break_glass:review",
    "authorization:decision_log:read",
)

PLATFORM_SUPER_ADMIN_PERMISSIONS: tuple[str, ...] = (
    "platform:rbac:manage",
    "platform:hospital:provision",
    "platform:hospital:lifecycle",
    "authorization:permission:read",
    "authorization:decision_log:read",
)

ROLE_PERMISSION_TEMPLATES: dict[str, tuple[str, ...]] = {
    "platform_super_admin": PLATFORM_SUPER_ADMIN_PERMISSIONS,
    "hospital_owner": HOSPITAL_OWNER_ALLOWLIST,
    "doctor": (
        "patient:record:read",
        "emr:clinical_note:read",
        "emr:clinical_note:create",
        "emr:clinical_note:approve",
        "clinical_orders:emergency:create",
        "authorization:break_glass:activate",
    ),
    "billing_clerk": ("billing:invoice:create",),
    "billing_approver": ("billing:invoice:approve", "billing:refund:approve"),
}

# Module 4 (`platform`) extended platform permissions & operator roles (seeded cleanly via 0006).
PLATFORM_EXTENDED_PERMISSIONS: tuple[SeedPermission, ...] = (
    SeedPermission("platform:operator:read", "Read platform operator directory", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:operator:manage", "Provision or suspend platform operators", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:config:read", "Read global platform settings", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:config:manage", "Modify global platform settings or replay DLQs", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:hospital:read", "Read cross-tenant hospital directory and workflows", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:subscription:read", "Read SaaS plans, hospital subscriptions, and invoices", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:subscription:manage", "Manage SaaS plans, subscriptions, invoices, and admin ledger", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:entitlement:read", "Read global feature flags and tenant entitlements", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:entitlement:manage", "Manage feature flags, kill switches, and tenant overrides", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:quota:read", "Read tenant usage counters and quota utilization", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:quota:manage", "Override tenant quotas and reconcile usage", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:analytics:read", "Read platform SaaS analytics and revenue rollups", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
    SeedPermission("platform:audit:read", "Read immutable platform administrative audit logs", is_inheritable=False, is_platform_only=True, requires_mfa=True, is_sensitive=True),
)

PLATFORM_OPS_PERMISSIONS: tuple[str, ...] = (
    "platform:hospital:read",
    "platform:hospital:provision",
    "platform:hospital:lifecycle",
    "platform:config:read",
    "platform:entitlement:read",
    "platform:entitlement:manage",
    "platform:quota:read",
    "platform:quota:manage",
    "platform:audit:read",
)

PLATFORM_BILLING_ADMIN_PERMISSIONS: tuple[str, ...] = (
    "platform:hospital:read",
    "platform:subscription:read",
    "platform:subscription:manage",
    "platform:quota:read",
    "platform:analytics:read",
    "platform:audit:read",
)

PLATFORM_SUPPORT_READONLY_PERMISSIONS: tuple[str, ...] = (
    "platform:operator:read",
    "platform:config:read",
    "platform:hospital:read",
    "platform:subscription:read",
    "platform:entitlement:read",
    "platform:quota:read",
    "platform:analytics:read",
    "platform:audit:read",
)

PLATFORM_EXTENDED_ROLE_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "platform_super_admin": tuple(p.code for p in PLATFORM_EXTENDED_PERMISSIONS),
    "platform_ops": PLATFORM_OPS_PERMISSIONS,
    "platform_billing_admin": PLATFORM_BILLING_ADMIN_PERMISSIONS,
    "platform_support_readonly": PLATFORM_SUPPORT_READONLY_PERMISSIONS,
}
