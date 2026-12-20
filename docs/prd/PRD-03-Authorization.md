# UHMS — PRD 03: Authorization & Access Control (`authorization`)

**Document ID:** PRD-03-AUTHORIZATION  
**Document Version:** 1.2 (Final Security Architecture Review Revision)  
**Verified Baseline Commit:** `dev` & `origin/dev` @ `46e402b74cb4872ee2badb1f48b3934bfa1f2b38` (PR #5 merged)  
**Module:** Module 3 — Authorization (RBAC + ABAC)  
**Implementation Branch:** `module/authorization` (created from `dev` @ `46e402b`)  
**Target Integration Branch:** `dev`  
**Priority:** Critical  
**Service Name:** `authorization` (`backend/services/authorization/`)  
**Owned PostgreSQL Schema:** `authorization`  
**PostgreSQL Roles:** `svc_authz_runtime` (public API & read pool) and `svc_authz_internal` (internal PDP, workers, onboarding/platform provisioning pool), both `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, non-owner  

---

## Changes from v1.1 to v1.2

| # | Area | Exact Revision Made in v1.2 |
|---|---|---|
| **1** | **Service Trust & Resource Ownership (§2, §8.1)** | Replaced naive `permission.module == caller_service` rule with a 4-part trust model distinguishing **Calling Service**, **Resource-Owning Service**, **Permission Namespace**, and **Attribute Authority**, backed by a `SERVICE_TRUST_REGISTRY` supporting legitimate cross-service authorizations while blocking attribute/ownership spoofing. Added positive and negative examples. |
| **2** | **`hospital_owner` Delegation & Privilege Boundaries (§4.3–§4.4)** | Strengthened `hospital_owner` boundaries with strict **Delegation Ceiling**, banned assignment of `platform` or `system` roles via tenant admin endpoints, banned self-elevation, banned weakening of mandatory ABAC or mandatory SoD rules, banned granting `break_glass:activate`, banned self-approval of privileged access, banned protected security setting tampering, and partitioned 6 distinct admin responsibility domains. |
| **3** | **Redis Key Isolation & Recovery (§3)** | Eliminated all `FLUSHALL` references (since Redis is shared with Auth, Tenant, and Gateway). Defined `authz:*`-namespaced keys only, targeted per-tenant/per-subject invalidation, single-flight safe cache reconstruction from authoritative PostgreSQL, no cached `ALLOW` without verified policy version freshness, and concrete failure/recovery scenarios. |
| **4** | **Controlled `pdp_strict` Rollout (§11)** | Removed automatic `pdp_strict` enablement on service startup. Specified initial default `bootstrap_only`, per-tenant rollout/bootstrap state tracking, 8 mandatory readiness checks, 5-stage phased rollout (`bootstrap_only -> backfill -> pdp_shadow_audit -> canary_strict -> pdp_strict`), activation governance, rollback procedure, monitoring/alerting, and zero fallback-to-ALLOW guarantees. |
| **5** | **Platform RLS & `SECURITY DEFINER` Hardening (§9.2–§9.3)** | Added explicit `SECURITY DEFINER` hardening spec: `SET search_path = authorization, pg_temp`, owned by migration role (never runtime/internal), `REVOKE ALL FROM PUBLIC`, explicit `EXECUTE` grants, zero dynamic SQL or caller identifiers, explicit `user_has_platform_assignment` verification, and tenant-to-platform escalation tests. |
| **6** | **`POST /internal/v1/tenant/scope/verify` Contract (§8.4)** | Defined complete HTTP contract (auth, request/response schemas, tenant/branch/department active-status & same-branch checks, error codes, timeout `2.0s`, retry, idempotency). |
| **7** | **Auth `amr` Propagation & Missing-MFA Rule (§8.2)** | Documented backward-compatible `amr` extraction from Auth Access JWT -> `ActorContext` -> Gateway `X-Actor-Assertion` -> PDP, and specified that missing/empty/untrusted `amr` tokens fail closed on `requires_mfa=True` (`DENY MFA_REQUIRED`). |
| **8** | **Break-Glass & Mandatory Audit Fail-Closed Guarantees (§7.2, §10.3)** | Mandated synchronous audit persistence (`decision_logs` + `outbox_events`) for `DENY`, `break_glass`, and `is_sensitive=True` checks; specified that audit persistence failure aborts break-glass activation and fails closed on sensitive `ALLOW` checks; added dedup & review closure lifecycle. |
| **9** | **Outbox Bootstrap Flow Using Actual Events (§8.3, §11.1)** | Mapped exact verified Module 2 outbox events (`tenant.hospital.registered.v1`, `tenant.membership.granted.v1`, `tenant.membership.updated.v1`, `tenant.membership.revoked.v1`), backoff/DLQ behavior, reconciliation/backfill, and per-tenant bootstrap completion states without distributed 2PC. |
| **10** | **16 Testable Acceptance Criteria (§13)** | Added 16 explicit acceptance criteria with Preconditions, Action, Expected Result, and Failure Behavior covering all review scenarios. |

---

## 1. Objective, Verified Baseline & Strict Module Boundaries

Establish an enterprise-grade, centralized, fail-closed **Hybrid RBAC + ABAC Authorization** microservice (`authorization`) for UHMS across platform, hospital (tenant), branch, department, and clinical resource scopes, preserving all Auth (Module 1), Tenant (Module 2), Gateway, and Phase 0 security controls.

### 1.1 Verified Existing Contracts in `dev` (`46e402b74cb4872ee2badb1f48b3934bfa1f2b38`)

Verified directly against repository source on `module/authorization` (identical to `origin/dev` and `dev`):

- **`ActorContext` ([context.py](file:///c:/Users/yanku/Documents/UHMS/backend/shared/context.py)):** Frozen Pydantic model with `user_id`, `session_id`, `actor_type`, `service_name`, `tenant_id`, `branch_id`, `correlation_id` (**`amr` is not present yet**).
- **Auth Access JWT ([service.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/auth/service.py#L148-L163)):** Emits `"amr": amr` (e.g., `["pwd"]`), `"iss": "uhms-auth"`, `"aud": "uhms-api"`, `"sub"`, `"sid"`, `"jti"`, `"ver"`, `"token_type": "access"`. Currently `validate_user_access_token`, `mint_actor_assertion`, and `verify_actor_assertion` ([security.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/security.py#L249-L413)) do not propagate `amr`.
- **Tenant Context Token ([security.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/security.py#L516-L544)):** EdDSA JWT (`iss="uhms-tenant"`, `aud="uhms-gateway"`, `token_type="tenant_context"`) carrying `sub`, `sid`, `tenant_id`, `branch_id`, `ver`, `h_ver`, `b_ver`, `jti`, `iat`, `exp`, validated fail-closed via Redis positive gates + Gateway fallback to `POST /internal/v1/tenant/context/verify`.
- **Tenant Dual Database Roles ([0003_tenant_dual_roles.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/tenant/migrations/versions/0003_tenant_dual_roles.py)):** `svc_tenant_runtime` (public API pool, `allow_internal_service=False`, RLS excludes `app.internal_service`) and `svc_tenant_internal` (internal/worker pool, `allow_internal_service=True`).
- **Tenant Onboarding & Events ([service.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/tenant/service.py#L265-L293)):**
  - `tenant.hospital.registered.v1`: `{"hospital_id", "code", "status", "primary_branch_id", "provisioned_by"}` *(does NOT carry `bootstrap_owner_user_id`)*
  - `tenant.membership.granted.v1`: `{"tenant_id", "user_id", "all_branches", "is_bootstrap_owner", "membership_version"}` *(carries `is_bootstrap_owner=True` during hospital onboarding)*
  - `tenant.membership.updated.v1` / `tenant.membership.revoked.v1`: `{"tenant_id", "user_id", "status", "all_branches", "membership_version"}`
  - `tenant.hospital.lifecycle_changed.v1`: `{"tenant_id", "previous_status", "new_status", "lifecycle_version", "reason", "actor_service"}`
  - `tenant.branch.updated.v1`: `{"tenant_id", "branch_id", "status", "lifecycle_version"}`
  - `auth.user.status_changed.v1`: `{"user_id", "previous_status", "new_status", "reason"}`

### 1.2 Strict Module Ownership Matrix

| Domain Concern | `auth` | `tenant` | `authorization` | Future Domain Services |
|---|---|---|---|---|
| Credentials, MFA `amr`, sessions, Access JWT | **Owns** | None | Reads verified `amr` / `user_id` via `ActorContext` | Reads `ActorContext` |
| Hospitals, branches, departments, facility hierarchy, memberships, `TenantContextToken` | None | **Owns** | References via UUID (`no cross-schema FK`); consumes events + `/scope/verify` | Validates active branch via `tenant` / `ActorContext` |
| Roles, inheritance, permissions, scopes, ABAC AST, SoD, Break-Glass, temp grants, PDP evaluation, `decision_logs` | None | None (transitions via PEP rollout) | **Owns** | Enforces decisions via shared PEP |

---

## 2. Authorization Architecture & Service Trust Model

### 2.1 Components (PAP / PDP / PEP / PIP)

- **PAP (`authorization` Management API):** Public tenant/platform routes (`/api/v1/authorization/*`) and internal provisioning routes (`/internal/v1/authorization/*`).
- **PDP (`authorization` Decision Engine):** Internal evaluation endpoints (`POST /internal/v1/authorization/evaluate`, `/evaluate-batch`), enforcing trust validation, 8-step Deny-Overrides evaluation, authoritative PostgreSQL versioning, and version-fenced Redis caching.
- **Gateway Security Edge:** Verifies Access JWT + `X-Tenant-Context`, enforces Global vs. Tenant-Scoped routing, strips untrusted client headers (`RESERVED_INTERNAL_HEADERS`), and signs `X-Service-Authorization` + `X-Actor-Assertion` (including `amr`). Gateway stays domain-policy agnostic.
- **Fine-Grained Domain PEP (`backend/common/authorization.py`):** Reusable async FastAPI dependency `require_permission(permission, *, resource_resolver=...)` used across `tenant` and future domain services. Sends caller `X-Service-Authorization` (`aud="authorization"`), Gateway `X-Actor-Assertion`, and resolved resource payload; fails closed (`403` / `503`).

### 2.2 Service Identity, Resource Ownership & Attribute Authority Registry

To support legitimate cross-service operations while blocking service impersonation or attribute fabrication, `authorization` enforces a configured `SERVICE_TRUST_REGISTRY` separating four distinct concepts:

1. **Calling Service (`caller_service`):** Verified cryptographically from `X-Service-Authorization` (`sub="svc:<name>"`, `aud="authorization"`).
2. **Resource-Owning Service (`resource_owner`):** The single microservice responsible for the authoritative persistence and state of `resource.type`.
3. **Permission Namespace (`permission.module`):** Module owning the requested `<module>:<resource>:<action>` permission.
4. **Attribute Authority:** Which service is permitted to assert authoritative security attributes (`owner_user_id`, `assigned_user_ids`, `created_by`, `classification`) on `resource`.

#### Trusted Registry Rules

| Registry Property | Enforcement Rule |
|---|---|
| `allowed_permission_namespaces` | Explicit set of permission prefixes `caller_service` may evaluate (always includes its own `<service>:*`, plus explicitly approved cross-service read/reference namespaces such as `encounter -> patient:record:read`, `patient -> tenant:branch:read`, `billing -> encounter:visit:read`). |
| `owned_resource_types` | Resource types for which `caller_service` is the authoritative owner (e.g., `emr -> ["clinical_note", "medical_record"]`; `tenant -> ["hospital", "branch", "department", "membership"]`). |
| `assertable_attributes` | Only `caller_service == resource_owner` may assert ownership/sensitivity attributes (`assigned_user_ids`, `owner_user_id`, `created_by`, `classification`) inside `/evaluate`. Cross-service callers may pass non-sensitive resource identifiers (`resource.id`, `resource.tenant_id`, `resource.branch_id`, `resource.type`) or must obtain a signed `X-Resource-Assertion` / call through the owning service! |
| `sync_namespace` (`permissions/sync`) | Strictly restricted to `permission.module == caller_service`; no service can register permissions in another service's namespace. |
| `subject` & `amr` Binding | Whenever `actor_type == "user"`, PDP asserts `subject.user_id == actor_assertion.user_id`, `subject.tenant_id == actor_assertion.tenant_id`, `subject.branch_id == actor_assertion.branch_id`, and `subject.amr == actor_assertion.amr`. Mismatch -> `403 ACTOR_ASSERTION_MISMATCH`. |

#### Service Trust Examples
- **Positive (Legitimate Cross-Service Check):** `encounter` (authenticated via `X-Service-Authorization: svc:encounter`) evaluates `"patient:record:read"` on `resource.type = "patient_record"` where registry explicitly allows `encounter -> patient:record:read` (non-ownership check). `encounter` supplies `tenant_id` and `branch_id` matching `X-Actor-Assertion` and does **not** supply forged `assigned_user_ids` or `created_by`; PDP evaluates RBAC/scope/branch/ABAC cleanly and returns `ALLOW`.
- **Negative (Unauthorized Namespace):** `billing` attempts `POST /internal/v1/authorization/evaluate` with `action = "emr:clinical_note:update"` (`billing` does not have `emr:*` in `allowed_permission_namespaces`). Rejected immediately with `403 SERVICE_NAMESPACE_MISMATCH`.
- **Negative (Attribute Authority Spoofing):** `billing` calls `/evaluate` for `"patient:record:read"` (allowed in registry) OR `emr:clinical_note:read` and injects `resource.assigned_user_ids = [attacker_uid]` or `resource.created_by = other_uid` when `billing` is NOT the `resource_owner` of `clinical_note`/`patient_record`. Rejected immediately with `403 ATTRIBUTE_AUTHORITY_DENIED` (`assertable_attributes` violation).
- **Negative (Subject Spoofing):** Any service passes `subject.amr = ["pwd", "mfa"]` in JSON while Gateway `X-Actor-Assertion` carries `amr = ["pwd"]`. Rejected immediately with `403 ACTOR_ASSERTION_MISMATCH`.

### 2.3 System Architecture & Evaluation Flow Diagrams

```mermaid
flowchart LR
    Client["Client Apps"] -->|"Bearer JWT + X-Tenant-Context"| GW["API Gateway (Auth + Tenant Context + Header Sanitization)"]

    GW -->|"Strips client X-* headers; signs X-Service-Authorization + X-Actor-Assertion (incl. amr)"| DomSvc["Domain Service PEP (tenant, patient, emr, encounter, billing)"]
    GW -->|"/api/v1/authorization/* (Global/Platform vs Tenant-Scoped)"| PAP["Authorization PAP Endpoints"]

    subgraph Authz["Authorization Microservice (authorization schema)"]
        PAP
        PDP["PDP Engine (Trust Registry -> Namespace/Attr Check -> 8-Step Deny-Overrides)"]
        Workers["Outbox Relay + Event Consumers (auth & tenant)"]
        PG[("PostgreSQL: authorization schema (svc_authz_runtime / svc_authz_internal + FORCE RLS)")]
        Redis[("Shared Redis (strict authz:* key prefix only)")]
    end

    DomSvc -->|"require_permission() -> POST /internal/v1/authorization/evaluate"| PDP
    PDP <-->|"Reads authz:tver / authz:uver / versioned snap; targeted rebuild on miss"| Redis
    PDP <--> PG
    PAP --> PG
    Workers --> PG
    AuthSvc["Auth Service"] -->|"auth.user.status_changed.v1"| Workers
    TenantSvc["Tenant Service"] <-->|"Events (hospital.registered, membership.granted/updated/revoked, lifecycle/branch) + POST /internal/v1/tenant/scope/verify"| Workers
    Workers -->|"authorization.* & mandatory audit alerts"| Audit["Audit & Notification Services"]
```

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant GW as API Gateway
    participant Dom as Calling Service (PEP)
    participant Authz as Authorization (PDP)
    participant Redis as Redis (authz:* only)
    participant PG as PostgreSQL (authorization)

    User->>GW: HTTPS + Auth JWT (amr) + X-Tenant-Context
    GW->>GW: Verify Auth JWT + TenantContextToken (fail-closed)
    GW->>Dom: Forward + X-Service-Authorization + X-Actor-Assertion (with amr)
    Dom->>Dom: Verify Gateway signatures -> ActorContext
    Dom->>Authz: POST /internal/v1/authorization/evaluate (X-Service-Auth, X-Actor-Assertion, action, resource, env)
    Authz->>Authz: 1. Validate caller_service + SERVICE_TRUST_REGISTRY (namespace & attribute authority) + ActorAssertion binding
    Authz->>Redis: MGET authz:tver:{tenant_id}, authz:uver:{tenant_id}:{user_id}
    alt Version fences valid & non-revoked
        Authz->>Redis: GET authz:snap:{tenant_id}:{user_id}:tv{tv}:uv{uv}
    end
    alt Missing version gate OR revoked OR snapshot miss
        Authz->>PG: Load authoritative policy_versions, active assignments, hierarchy, ABAC, SoD, break_glass
        PG-->>Authz: Committed policy state + current policy_version
        Authz->>Redis: Reconstruct ONLY authz:tver / authz:uver / authz:snap (TTL clamped to earliest expiry)
    end
    Authz->>Authz: 2-8. Cross-tenant/Branch ceiling -> Explicit Deny -> MFA (amr) -> Dynamic SoD -> Break-Glass -> RBAC/Scope -> Mandatory ABAC
    alt Decision in (DENY, break_glass) OR permission.is_sensitive == True
        Authz->>PG: Sync INSERT authorization.decision_logs + outbox_events (commit required BEFORE returning ALLOW)
        alt Audit write fails
            Authz-->>Dom: 503 AUDIT_PERSISTENCE_FAILED (fail closed)
        end
    end
    Authz-->>Dom: 200 EvaluationResponse
    alt allowed == true
        Dom-->>User: 200/201 Business Response
    else allowed == false
        Dom-->>User: 403 FORBIDDEN (reason_code)
    end
```

---

## 3. Redis Key Namespace, Version Consistency & Targeted Recovery

Redis is shared across Auth, Tenant, Gateway, and Authorization. **Global Redis resets (`FLUSHALL` / `FLUSHDB`) are strictly forbidden in authorization logic and operational procedures.**

### 3.1 Strictly Namespaced `authorization` Keys
- `authz:tver:{tenant_id}` (`00000000-0000-0000-0000-000000000000` for platform policies): holds `"v:{committed_version}"`.
- `authz:uver:{tenant_id}:{user_id}`: holds `"v:{subject_version}"` or `"revoked"`.
- `authz:snap:{tenant_id}:{user_id}:tv{tver}:uv{uver}`: immutable JSON policy snapshot keyed by exact `(tver, uver)` pair!

### 3.2 Invalidation, Freshness & Concurrent Update Guarantees
1. **No Cached `ALLOW` Without Verified Freshness:** On every `/evaluate`, PDP runs `MGET` on `authz:tver:{tenant_id}` and `authz:uver:{tenant_id}:{user_id}` **first**. Only if both keys exist, neither is `"revoked"`, and `authz:snap:{tenant_id}:{user_id}:tv{tv}:uv{uv}` exists and has unexpired temporal grants (`valid_until > now()`, `break_glass.expires_at > now()`) may cached `ALLOW` rules be used.
2. **Targeted Cache-Aside Fence (Concurrent Mutation Safety):**
   - Policy mutations acquire `SELECT ... FOR UPDATE` on `authorization.policy_versions` (`tenant_id`), bump `version = version + 1`, flush DB, update `authz:tver:{tenant_id}` / `authz:uver:{tenant_id}:{user_id}` in Redis (failing closed `503` + DB rollback if Redis fails), and commit PG.
   - Because snapshot keys embed `tv{tver}:uv{uver}`, an older concurrent evaluation thread building a snapshot for `tv{5}` **writes only to `...:tv5:uv{m}`**, never overwriting or poisoning `authz:tver` (`v:6`) or future `...:tv6:uv{m}` snapshots!
   - **Targeted Invalidations Only:** Explicit purge operations delete/expire only `authz:uver:{tenant_id}:{user_id}` / `authz:snap:{tenant_id}:{user_id}:*` (via `SCAN` + `UNLINK`/`DEL` on `authz:*` prefix) — never touching `revoked:sid:*` (`auth`) or `tctx:*` (`tenant`).
3. **Grant-Bounded TTL Clamping:** Snapshot `SETEX` TTL = `min(AUTHZ_CACHE_TTL_SECONDS, earliest_temp_grant_remaining_s, earliest_break_glass_remaining_s)` (or `0` = do not cache `ALLOW` if within 2 seconds of expiry).

### 3.3 Failure & Targeted Recovery Scenarios

| Scenario | Behavior |
|---|---|
| **Redis completely unreachable** | Fail closed immediately with `503 AUTH_DEPENDENCY_UNAVAILABLE`. Never fall back to cached `ALLOW` or DB-only `ALLOW` when security revocation state in Redis cannot be verified (matching Auth & Tenant fail-closed policy). |
| **Redis empty after restart (`authz:*` keys missing) while Redis is up** | Both `authz:tver` / `authz:uver` return `None`. PDP queries authoritative PostgreSQL (`policy_versions`, `role_assignments`, `break_glass_sessions`, `user_permission_denies`), reconstructs positive `authz:tver`, `authz:uver`, and `authz:snap:tv{N}:uv{M}` cleanly (writing `"revoked"` if user is suspended/revoked), and evaluates against authoritative PG without affecting any `auth` or `tenant` keys. |
| **Partial Redis eviction (`authz:snap` evicted, `authz:tver`/`uver` intact)** | PDP reads current PG policy state matching or reconciling `(tver, uver)`, writes fresh `authz:snap` if `tver`/`uver` match committed PG (never elevating over a higher `"revoked"`/`min_ver` in Redis), and evaluates safely. |
| **DB commit rolls back after Redis `authz:tver` bumped (`redis_ver > db_ver`)** | Next authoritative load detects `redis_ver > db_ver`, refuses stale snapshots, reconciles `db_ver = redis_ver + 1` monotonically on next write or evaluates directly from DB + updates snapshot key under reconciled version, preventing stale-ALLOW reuse. |

---

## 4. Role Management, Delegation Ceiling & `hospital_owner` Restrictions

### 4.1 Role Categories & Same-Tenant Inheritance
- Categories: `system` (`tenant_id IS NULL`, `is_immutable=True`), `platform` (`tenant_id IS NULL`), `hospital` (`tenant_id` NOT NULL), `branch` (`tenant_id` NOT NULL), `custom` (`tenant_id` NOT NULL).
- **Strict Tenant Assignment Boundary:** Public `/api/v1/authorization/assignments` **cannot assign `role_category = 'platform'` or `is_immutable = True` `system` admin roles** (such as `hospital_owner` or `system_super_admin`). `hospital_owner` is granted exclusively by `svc_authz_internal` during onboarding or platform backfill! Standard hospital roles (e.g., `hospital_admin`, `branch_manager`, `doctor`, `nurse`, `pharmacist`) are instantiated per tenant as assignable `hospital` / `branch` / `custom` roles (or cloned from `system` role templates by internal onboarding / authorized role cloning within the delegation ceiling).
- **Role Inheritance (`role_hierarchy`):** Enforced via service DFS (`depth <= 4`, zero cycles) AND PostgreSQL trigger (`BEFORE INSERT OR UPDATE ON authorization.role_hierarchy`) guaranteeing `child_role.tenant_id == hierarchy.tenant_id` and `(parent_role.tenant_id == child_role.tenant_id OR (parent_role.tenant_id IS NULL AND parent_role.role_category = 'system' AND parent_role.is_tenant_template IS TRUE))`. Permissions with `is_inheritable = False` never propagate.

### 4.2 Strictly Defined `hospital_owner` Permission Allowlist

`hospital_owner` is granted ONLY at onboarding (`svc_authz_internal`) with `scope_type='tenant'` and holds the exact allowlist below:

- **1. Hospital & Organization Governance (`tenant`):**
  - `tenant:hospital:read`, `tenant:hospital:update` *(profile/settings/timezone/currency only; never suspension/archival/quota)*
  - `tenant:branch:read`, `tenant:branch:create`, `tenant:branch:update`
  - `tenant:department:read`, `tenant:department:create`, `tenant:department:update`
  - `tenant:facility:read`, `tenant:facility:manage` *(buildings, floors, wards, rooms)*
  - `tenant:numbering:read`, `tenant:numbering:manage`
  - `tenant:membership:read`, `tenant:membership:grant`, `tenant:membership:update`, `tenant:membership:revoke`
- **2. Role & Custom Permission Governance (`authorization`):**
  - `authorization:permission:read`, `authorization:permission:create` *(strictly `custom:<tenant_code>:<resource>:<action>`)*
  - `authorization:role:read`, `authorization:role:create`, `authorization:role:update`, `authorization:role:delete` *(mutable tenant roles only)*
- **3. Assignment & Policy Governance (`authorization`):**
  - `authorization:assignment:read`, `authorization:assignment:grant`, `authorization:assignment:update`, `authorization:assignment:revoke`
  - `authorization:policy:read`, `authorization:policy:manage` *(optional/non-mandatory or additive tenant ABAC rules only; cannot disable/alter system `is_protected=True` policies)*
  - `authorization:sod_rule:read`, `authorization:sod_rule:manage` *(additive tenant SoD rules only; cannot disable `is_mandatory=True` rules)*
- **4. Audit & Break-Glass Oversight (`authorization`):**
  - `authorization:break_glass:review` *(audit/review only; **excludes** `break_glass:activate`)*
  - `authorization:decision_log:read`

### 4.3 Hard `hospital_owner` Anti-Escalation & Delegation Ceiling Rules

1. **Delegation Ceiling Invariant:** No administrator (`hospital_owner` or delegated admin) can create a role, modify a role's permissions, or grant a role assignment containing any permission NOT held within the caller's own active delegable permission set (or outside the caller's `tenant`/`branch`/`department` scope). Attempting to include `platform:*`, `authorization:permission:sync`, `authorization:break_glass:activate`, or any unheld clinical permission fails closed (`403 DELEGATION_CEILING_EXCEEDED`).
2. **No Assignment of `platform` or Protected `system` Roles:** Tenant endpoints reject assigning any role with `role_category = 'platform'` or `role_category = 'system'` (specifically `hospital_owner` / `system_*` immutable roles) with `403 PROTECTED_ROLE_ASSIGNMENT_FORBIDDEN`.
3. **No Self-Elevation or Self-Approval:** Callers cannot grant/modify/reactivate their own `role_assignments`, cannot modify roles currently assigned to themselves to add new permissions (`403 SELF_ELEVATION_FORBIDDEN`), and cannot approve/review their own break-glass sessions (`reviewer_id != session.user_id`).
4. **Protected Mandatory Policies & SoD:** System mandatory ABAC policies (`is_protected = True`) and mandatory SoD rules (`is_mandatory = True`) are immutable to all tenant callers (`403 PROTECTED_POLICY_IMMUTABLE`).
5. **No Modification of Protected Security Settings:** Tenant admins cannot alter `policy_versions`, `audit` enforcement flags, PDP trust registries, or subscription/quota limits.

### 4.4 Explicit Segregation of Administrative Responsibilities

| Responsibility Area | Dedicated Permissions | Governance Boundary |
|---|---|---|
| **Hospital & Facility Admin** | `tenant:hospital:*`, `branch:*`, `department:*`, `facility:*`, `numbering:*` | Organizational structure & settings only |
| **Role Admin** | `authorization:role:*`, `authorization:permission:read/create` | Creates/maintains tenant roles <= delegation ceiling; cannot assign users |
| **User Assignment Admin** | `tenant:membership:*`, `authorization:assignment:*` | Grants/revokes user memberships & role assignments; checked by Static SoD against Role Admin & Break-Glass Reviewer if enabled |
| **Security Policy Admin** | `authorization:policy:*`, `authorization:sod_rule:*` | Manages additive tenant ABAC & SoD policies; cannot weaken `is_protected`/`is_mandatory` controls |
| **Break-Glass Reviewer** | `authorization:break_glass:review`, `authorization:decision_log:read` | Reviews emergency accesses; statically/dynamically barred from reviewing self or holding `break_glass:activate` without dual oversight |
| **Platform Admin** | `platform:rbac:manage`, `platform:hospital:*`, `platform:policy:manage` | Strictly `tenant_id IS NULL` & `scope_type='platform'`; isolated via Gateway global routing + Platform RLS |

---

## 5. Permission Catalogue & Custom Namespace Stability

- Canonical format: `<module>:<resource>:<action>`.
- Custom permissions created by tenants must use `custom:<tenant_code>:<resource>:<action>` stored alongside non-null `tenant_id` (derived from verified `ActorContext.tenant_id`), cannot start with any reserved module (`auth`, `tenant`, `authorization`, `platform`, `staff`, `patient`, `emr`, `clinical_orders`, `pharmacy`, `billing`, etc.), and have immutable `code` post-creation (`UNIQUE (tenant_id, lower(code))` + global `UNIQUE (lower(code))`).

---

## 6. Tenant-Wide vs. Branch-Scoped Authorization Matrix

Per Module 2, `ActorContext.branch_id = None` is valid only when `all_branches = True`.

| `ActorContext.branch_id` | Assignment `scope_type` | `resource.branch_id` | PDP Result |
|---|---|---|---|
| `None` (Tenant-wide) | `tenant` | `None` (Hospital-wide) | **ALLOW** |
| `None` (Tenant-wide) | `tenant` | `B1` (Branch-owned) | **ALLOW** (calling service verifies `B1` active via Tenant) |
| `None` (Tenant-wide) | `branch(B1)` | `None` (Hospital-wide) | **DENY (`BRANCH_SCOPE_MISMATCH`)** |
| `None` (Tenant-wide) | `branch(B1)` | `B1` | **ALLOW** |
| `None` (Tenant-wide) | `branch(B1)` | `B2` | **DENY (`BRANCH_SCOPE_MISMATCH`)** |
| `B1` (Branch-scoped session) | `tenant` or `branch(B1)` | `None` (Hospital-wide) | **DENY (`BRANCH_SCOPE_MISMATCH`)** |
| `B1` (Branch-scoped session) | `tenant` or `branch(B1)` | `B1` | **ALLOW** |
| `B1` (Branch-scoped session) | `tenant` or `branch(B1)` | `B2` | **DENY (`BRANCH_SCOPE_MISMATCH`)** — session branch is strict ceiling |

---

## 7. ABAC Engine, Break-Glass Boundaries & Audit Guarantees

### 7.1 ABAC Mandatory Policy Semantics (`is_mandatory=True`)
- Evaluation follows **RBAC AND Mandatory-ABAC with Deny-Overrides**:
  1. Any active `effect='deny'` ABAC policy (or `user_permission_denies`) matching the request -> immediate **`DENY (ABAC_EXPLICIT_DENY)`**.
  2. **All** active `effect='allow'` policies marked `is_mandatory=True` matching `(tenant_id, permission_pattern, resource_type)` in scope must evaluate `True`; if any returns `False`, evaluation fails closed (`DENY ABAC_MANDATORY_POLICY_FAILED`).
  3. Non-mandatory `allow` policies never grant access missing from RBAC.

### 7.2 Break-Glass Emergency Access & Mandatory Audit Fail-Closed Guarantees
- **Boundaries:** May override missing `assigned_resource` care-team assignment or `restricted_phi` sensitivity barriers **only** for permissions with `break_glass_eligible = True` within the active session's `expires_at` (`<= 240m`), `tenant_id`, and `target_resource_type`/`target_resource_id`. **Never** overrides cross-tenant isolation, `ActorContext.branch_id` ceiling, inactive tenant/branch/user status, explicit `DENY` policies, `requires_mfa=True`, or Static/Dynamic SoD.
- **Synchronous Audit Persistence Guarantee:**
  - `DENY` decisions, all Break-Glass activations/evaluations/reviews, and all `is_sensitive=True` permission evaluations **must write `authorization.decision_logs` (and `authorization.outbox_events` for break-glass/high-risk denies) synchronously inside the database transaction before returning**.
  - **Fail-Closed Audit Rule:** If writing the mandatory audit record to PostgreSQL fails, Break-Glass activation is rolled back and rejected (`503 AUDIT_PERSISTENCE_FAILED`), and any sensitive `ALLOW` PDP response is aborted (`503 AUDIT_PERSISTENCE_FAILED`) — **never** returning `allowed=True` without its mandatory audit trail!
  - **Zero PHI & Deduplication:** Schema validation rejects/strips PHI fields (`patient_name`, `mrn`, `dob`, `diagnosis`, etc.); `decision_logs` records only UUIDs, classification tags, `reason_code`, `policy_version`, `correlation_id`, and unique `decision_id`; outbox events carry unique `event_id` for consumer idempotency (`processed_events`).
  - **Review & Closure:** Break-glass sessions transition `pending_review -> approved | flagged_violation` via `POST /break-glass/{id}/review` enforcing `reviewer_id != session.user_id`. Overdue unreviewed expired sessions trigger periodic warning outbox events.

### 7.3 Exact 8-Step Evaluation Precedence
1. Authenticate `X-Service-Authorization` (`aud="authorization"`), validate `SERVICE_TRUST_REGISTRY` (allowed permission namespace + resource attribute authority), and verify `subject` + `amr` == Gateway `X-Actor-Assertion`.
2. Enforce cross-tenant (`resource.tenant_id == actor.tenant_id` outside `platform`) and branch session ceiling (`actor.branch_id` vs `resource.branch_id`).
3. Evaluate Explicit `DENY` policies (`abac_policies.effect='deny'` + `user_permission_denies`).
4. Enforce `permission.requires_mfa` against verified `actor.amr` (missing/empty `amr` -> `DENY MFA_REQUIRED`).
5. Enforce Dynamic SoD (`resource.created_by != actor.user_id` on SoD-protected actions).
6. Evaluate active unexpired `break_glass_sessions` if `permission.break_glass_eligible == True` and target scope matches.
7. Evaluate RBAC role assignments (including valid `valid_from`/`valid_until` bounds & scope compatibility, applying Step 6 Break-Glass clinical-assignment exception if active for an eligible clinical role).
8. Evaluate all matching `is_mandatory=True` `allow` ABAC policies -> persist mandatory synchronous audit record -> return `ALLOW` / `DENY`.

---

## 8. Cross-Service Integration & Contracts

### 8.1 Auth `amr` Propagation (Backward-Compatible Phase 0 Extension)
- Auth (`backend/services/auth/service.py`) already emits `"amr": ["pwd"]` in Access JWTs.
- Module 3 extends cleanly without breaking existing services:
  1. [context.py](file:///c:/Users/yanku/Documents/UHMS/backend/shared/context.py): Add `amr: tuple[str, ...] = ()` to `ActorContext`.
  2. [security.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/security.py): `validate_user_access_token()` parses optional `payload.get("amr")` into `tuple[str, ...]` (older tokens lacking `amr` yield `()`). `mint_actor_assertion()` serializes `"amr": list(actor.amr)`; `verify_actor_assertion()` restores `amr=tuple(...)` (`()` if absent in older assertions).
  3. Gateway strips any client-supplied `x-amr`, `x-roles`, `x-permissions`, `x-break-glass`, `x-authz-scope` via `RESERVED_INTERNAL_HEADERS`.
  4. **Missing/Empty/Untrusted `amr` Security Rule:** `amr = ()` is **never** treated as MFA-authenticated (`requires_mfa=True` checks `"mfa" in actor.amr` and fails closed with `403 MFA_REQUIRED`).

### 8.2 Verified Auth & Tenant Outbox Event Contracts (`authorization` Consumers)
- `auth.user.status_changed.v1`: Revokes user's `role_assignments` & `break_glass_sessions`, bumps Redis `authz:uver` to `"revoked"`.
- `tenant.hospital.registered.v1`: `{"hospital_id", "code", "status", "primary_branch_id", "provisioned_by"}` -> initializes `authorization.policy_versions` row & `authorization.tenant_rollout_states` entry (`pending`).
- `tenant.membership.granted.v1`: `{"tenant_id", "user_id", "all_branches", "is_bootstrap_owner", "membership_version"}` -> when `is_bootstrap_owner is True`, idempotently provisions initial `hospital_owner` assignment (`scope='tenant'`) and marks bootstrap status `completed`!
- `tenant.membership.revoked.v1` / `tenant.membership.updated.v1`: Updates/revokes affected assignments, reconciles branch removals if `all_branches` changed to `False` via Tenant API, and bumps `authz:uver`.
- `tenant.hospital.lifecycle_changed.v1` & `tenant.branch.updated.v1`: Bumps `policy_versions` and refreshes targeted `authz:tver:{tenant_id}` Redis gate.

### 8.3 Gateway Routing & Platform Security (`backend/gateway/`)
- Add `"authorization/" -> ("authorization", settings.AUTHORIZATION_SERVICE_URL)`.
- Classification:
  - **Public:** None.
  - **Authenticated Global (`_AUTHENTICATED_GLOBAL_PATHS`):** `authorization/my-permissions` (global or tenant) and `authorization/platform/*` (requires Auth JWT; Gateway enforces `X-Tenant-Context` is **absent/rejected `403` if supplied**, guaranteeing platform endpoints always execute with `tenant_id=None`).
  - **Authenticated Tenant-Scoped:** All other `authorization/*` routes (`roles*`, `assignments*`, `policies*`, `sod-rules*`, `break-glass*`, `decision-logs*`, `permissions*`) require mandatory `X-Tenant-Context`.
  - **Blocked Internal:** `/internal/*`, `/api/v1/internal/*` -> `404`.

### 8.4 Internal Tenant Scope Verification Endpoint Contract (`POST /internal/v1/tenant/scope/verify`)
Authorization **never** reads `tenant.*` tables directly. Before persisting `branch`- or `department`-scoped assignments, `authorization` calls Tenant:
- **Endpoint:** `POST /internal/v1/tenant/scope/verify` (on `tenant-service` internal router, backed by `svc_tenant_internal` via `get_internal_db_session`).
- **Authentication:** Mandatory `X-Service-Authorization` (`aud="tenant"`, caller allowlisted e.g. `authorization`). Fails `401`/`403` otherwise.
- **Request Schema (`InternalScopeVerifyRequest`):**
  ```json
  {
    "tenant_id": "UUID (required)",
    "branch_id": "UUID | null (optional)",
    "department_id": "UUID | null (optional)",
    "user_id": "UUID | null (optional: check active membership + branch access)",
    "require_active_hospital": true,
    "require_active_branch": true,
    "require_active_department": true
  }
  ```
- **Validation Rules:**
  1. Hospital `tenant_id` exists (`deleted_at IS NULL`) and `status == 'active'` (if `require_active_hospital`).
  2. If `branch_id` supplied: exists under `tenant_id` (`deleted_at IS NULL`) and `status == 'active'` (if `require_active_branch`).
  3. If `department_id` supplied: exists under `tenant_id` (`deleted_at IS NULL`), `is_active == True` (if `require_active_department`), and if `branch_id` AND `department.branch_id` are both non-null, `department.branch_id == branch_id` (`409 DEPARTMENT_BRANCH_MISMATCH`).
  4. If `user_id` supplied: active `TenantMembership` exists, and if `branch_id` supplied and `not all_branches`, `BranchMembership` covers `branch_id`.
- **Response (`200 OK`, `ApiResponse[InternalScopeVerifyResponse]`):**
  `{"valid": true, "hospital_status": "active", "branch_status": "active|null", "department_branch_id": "UUID|null", "department_active": true, "membership_active": true|null}`
- **Error Codes:** `404 TENANT_NOT_FOUND | BRANCH_NOT_FOUND | DEPARTMENT_NOT_FOUND`, `403 TENANT_INACTIVE_OR_SUSPENDED | BRANCH_INACTIVE | MEMBERSHIP_REQUIRED | BRANCH_ACCESS_DENIED`, `409 DEPARTMENT_INACTIVE | DEPARTMENT_BRANCH_MISMATCH`.
- **Timeout, Retry & Idempotency:** Read-only idempotent check; client timeout `2.0s`; at most `1` retry on transient `httpx.ConnectError` (never on `4xx` or `TimeoutException` beyond budget); if unreachable, calling PAP/assignment operation **fails closed (`503`)**.

---

## 9. Database Design (`authorization`), Dual Roles & Hardened Platform RLS

### 9.1 Core Tables & ER Overview
Includes `permissions`, `roles`, `role_hierarchy`, `role_permissions`, `role_assignments`, `assignment_scopes`, `user_permission_denies`, `abac_policies`, `sod_rules`, `break_glass_sessions`, `policy_versions`, `tenant_rollout_states`, `decision_logs`, `outbox_events`, `processed_events` (`version_table_schema="authorization"`). Zero cross-schema FKs.

```mermaid
erDiagram
    PERMISSIONS {
        uuid id PK
        uuid tenant_id "NULL for system; NOT NULL for custom"
        string code UK
        string module
        string resource
        string action
        boolean is_system
        boolean is_inheritable
        boolean is_platform_only
        boolean requires_mfa
        boolean is_sensitive
        boolean break_glass_eligible
    }
    ROLES {
        uuid id PK
        uuid tenant_id "NULL for system/platform"
        string code
        string role_category "system|platform|hospital|branch|custom"
        boolean is_immutable
        string status
        timestamptz deleted_at
    }
    ROLE_HIERARCHY {
        uuid id PK
        uuid tenant_id
        uuid parent_role_id FK
        uuid child_role_id FK
    }
    ROLE_PERMISSIONS {
        uuid id PK
        uuid tenant_id
        uuid role_id FK
        uuid permission_id FK
    }
    ROLE_ASSIGNMENTS {
        uuid id PK
        uuid tenant_id "NULL ONLY when scope_type = platform"
        uuid user_id
        uuid role_id FK
        string scope_type
        string status
        timestamptz valid_from
        timestamptz valid_until
        int subject_version
    }
    ASSIGNMENT_SCOPES {
        uuid id PK
        uuid tenant_id
        uuid assignment_id FK
        uuid branch_id
        uuid department_id
    }
    ABAC_POLICIES {
        uuid id PK
        uuid tenant_id
        string code
        string effect "allow|deny"
        string permission_pattern
        string resource_type
        jsonb condition_ast
        boolean is_mandatory
        boolean is_protected
        boolean is_active
    }
    SOD_RULES {
        uuid id PK
        uuid tenant_id
        string code
        string rule_type
        uuid left_role_id FK
        uuid right_role_id FK
        boolean is_mandatory
        boolean is_active
    }
    BREAK_GLASS_SESSIONS {
        uuid id PK
        uuid tenant_id
        uuid branch_id
        uuid user_id
        string reason_code
        string justification
        string target_resource_type
        uuid target_resource_id
        string status
        timestamptz expires_at
        string review_status
        uuid reviewed_by
    }
    TENANT_ROLLOUT_STATES {
        uuid tenant_id PK
        string bootstrap_status "pending|completed|failed"
        string enforcement_mode "bootstrap_only|pdp_shadow_audit|pdp_strict"
        timestamptz updated_at
    }
    POLICY_VERSIONS {
        uuid tenant_id PK
        bigint version
        timestamptz updated_at
    }
    DECISION_LOGS {
        uuid id PK
        uuid tenant_id
        uuid user_id
        string caller_service
        string permission_code
        string decision
        string reason_code
        bigint policy_version
        uuid break_glass_id
        timestamptz created_at
    }

    ROLES ||--o{ ROLE_PERMISSIONS : grants
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : mapped
    ROLES ||--o{ ROLE_HIERARCHY : inherits
    ROLES ||--o{ ROLE_ASSIGNMENTS : assigned
    ROLE_ASSIGNMENTS ||--o{ ASSIGNMENT_SCOPES : scoped
    ROLES ||--o{ SOD_RULES : conflicts
```

### 9.2 Dual Roles (`svc_authz_runtime` & `svc_authz_internal`)
- Both created in `0001_initial_authorization_schema` with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, non-owners of schema/tables, and zero access to `public`, `base`, `auth`, `tenant`.
- `svc_authz_runtime` policies **never inspect `app.internal_service`** and hold zero grants on `processed_events`, `policy_versions`, and `tenant_rollout_states`.
- `svc_authz_internal` policies require `NULLIF(current_setting('app.internal_service', true), '') = 'true'`.

### 9.3 Hardened Platform RLS (`tenant_id IS NULL`) & `SECURITY DEFINER` Rules
- **Table Check Constraints:**
  - `role_assignments`: `CHECK ((scope_type = 'platform' AND tenant_id IS NULL) OR (scope_type <> 'platform' AND tenant_id IS NOT NULL))`
  - `roles`: `CHECK ((role_category IN ('system', 'platform') AND tenant_id IS NULL) OR (role_category IN ('hospital', 'branch', 'custom') AND tenant_id IS NOT NULL))`
- **`SECURITY DEFINER` Function Hardening (`authorization.user_has_platform_assignment(target_user UUID)`):**
  1. Owned by migration owner (never `svc_authz_runtime` or `svc_authz_internal`).
  2. Declared `STABLE SECURITY DEFINER SET search_path = authorization, pg_temp` (prevents search_path hijacking).
  3. Zero dynamic SQL (`EXECUTE`) and zero caller-controlled identifiers; purely static parameterized predicate checking `target_user IS NOT NULL`, `ra.tenant_id IS NULL`, `ra.scope_type = 'platform'`, `ra.status = 'active'`, and `(ra.valid_until IS NULL OR ra.valid_until > now())`.
  4. `REVOKE ALL ON FUNCTION authorization.user_has_platform_assignment(UUID) FROM PUBLIC;` followed by `GRANT EXECUTE ... TO svc_authz_runtime, svc_authz_internal;`.
- **Platform RLS Enforcement (`svc_authz_runtime`):**
  - Any `tenant_id IS NULL` platform row (`role_category='platform'` or `scope_type='platform'`) is readable/writable by `svc_authz_runtime` **ONLY** when `NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL` **AND** `authorization.user_has_platform_assignment(NULLIF(current_setting('app.current_user_id', true), '')::uuid)` is `TRUE` (and `SELECT` on a user's own discovery row `user_id = current_user_id`). Tenant-scoped connections (`app.current_tenant_id != ''`) **never** see or mutate platform rows!

---

## 10. API Contracts & Limits

- **Public PAP (`/api/v1/authorization/*`):**
  - `GET /my-permissions` (Global or Tenant)
  - `GET /permissions`, `POST /permissions/custom`
  - `GET/POST/PATCH/DELETE /roles*` (immutable `system`/`platform` roles rejected `403`; subset delegation + self-elevation checks enforced)
  - `GET/POST/PATCH/DELETE /assignments*` (rejects `platform`/`system` protected roles `403`, enforces Static SoD `409`, calls Tenant `/scope/verify` for `branch`/`department`)
  - `GET/POST/PATCH /policies*`, `/sod-rules*` (protects `is_protected`/`is_mandatory` rules `403`)
  - `POST /break-glass`, `/break-glass/{id}/revoke`, `/break-glass/{id}/review`
  - `GET /decision-logs`
  - `GET/POST/PATCH /platform/*` (Gateway rejects `X-Tenant-Context`; requires `platform` scope + `"mfa" in actor.amr`)
- **Internal PDP (`/internal/v1/authorization/*`):**
  - `POST /evaluate` (single check)
  - `POST /evaluate-batch` (`min_length=1`, **`max_length=50`**, single verified `subject` bound to `X-Actor-Assertion`, rejects `> 50` with `422`)
  - `POST /permissions/sync` (`permission.module == caller_service`)
  - `POST /bootstrap-owner` (idempotent `Idempotency-Key` grant of `hospital_owner`, updates `tenant_rollout_states.bootstrap_status = 'completed'`)
- **Audit Persistence Policy:**
  - `DENY`, `break_glass`, and `is_sensitive=True` checks write `decision_logs` **synchronously** (failure -> transaction rollback + `503 AUDIT_PERSISTENCE_FAILED`). Routine non-sensitive `ALLOW` checks log per `AUTHZ_LOG_ROUTINE_ALLOWS` (`sampled`/`async`) without storing PHI.

---

## 11. Transaction-Safe Onboarding & Controlled `pdp_strict` Rollout

### 11.1 Transaction-Safe Bootstrap Owner Provisioning (No 2PC)
1. **Tenant Local ACID Commit:** `POST /internal/v1/tenant/hospitals` commits `Hospital` + `Branch` + `TenantMembership(is_bootstrap_owner=True)` + outbox events `tenant.hospital.registered.v1` and `tenant.membership.granted.v1` (`is_bootstrap_owner=True`). No uncommitted HTTP call to `authorization` occurs inside Tenant's SQL transaction.
2. **Idempotent Event Convergence & Warm-Push:**
   - `authorization` consumes `tenant.hospital.registered.v1` and `tenant.membership.granted.v1` (`is_bootstrap_owner=True`) via RabbitMQ (`RETRY_BACKOFF_SECONDS = (5, 30, 120)` + `.dlq`, `authorization.processed_events` deduplication) and grants `hospital_owner` (`scope='tenant'`) idempotently on `(tenant_id, user_id, hospital_owner)`.
   - Post-commit caller/backfill may invoke `POST /internal/v1/authorization/bootstrap-owner` cleanly after Tenant commits to eliminate async queue delay; duplicates coalesce idempotently.
   - Partial failure (e.g., transient RabbitMQ delay) leaves `tenant_rollout_states.bootstrap_status = 'pending'` until consumer or reconciliation CLI completes it cleanly.

### 11.2 Controlled `pdp_strict` Rollout Process (Default = `bootstrap_only` Initially)

**`TenantSettings.AUTHZ_ENFORCEMENT_MODE` starts as `"bootstrap_only"` on deployment** — strict enforcement is NEVER auto-activated merely because `authorization` starts.

- **Rollout Stages & Per-Tenant Tracking (`authorization.tenant_rollout_states` + `TenantSettings`):**
  - **Stage 0 (`bootstrap_only`):** `authorization` deployed, schema migrated, outbox consumers & `decision_logs` healthy; `tenant` continues using `is_bootstrap_owner` while `authorization` collects event parity.
  - **Stage 1 (Backfill & Readiness Gate):** Run idempotent backfill CLI syncing all active `is_bootstrap_owner=True` memberships; set `bootstrap_status = 'completed'`.
  - **Stage 2 (`pdp_shadow_audit`):** `tenant` calls PDP on admin actions and logs shadow comparison discrepancies (`bootstrap_owner` vs `authorization` PDP) without blocking traffic, validating zero false denies.
  - **Stage 3 (Canary Per-Tenant `pdp_strict`):** Selected test/canary tenants flip `enforcement_mode = 'pdp_strict'` via controlled operator change.
  - **Stage 4 (Global `pdp_strict`):** Only after all 8 readiness checks below pass and release owner authorizes activation.
- **8 Mandatory Pre-Activation Verification Checks:**
  1. 100% of active `is_bootstrap_owner` memberships backfilled (`bootstrap_status = 'completed'`).
  2. Core `system` roles, `hospital_owner` allowlist, and service permission catalogues registered (`permissions/sync`).
  3. Tenant `hospital_owner` role assignments verified present and active for every active hospital.
  4. `tenant` routes wired with `require_permission()` PEP dependencies.
  5. Gateway routing verified (`authorization/platform/*` rejects `X-Tenant-Context`; tenant routes require `X-Tenant-Context`).
  6. PDP unavailability/timeout/Redis-loss tests verified failing closed (`503`).
  7. End-to-end hospital lifecycle, branch, facility, and membership workflows pass in `pdp_shadow_audit` and canary `pdp_strict`.
  8. `authorization.decision_logs` synchronous audit persistence and outbox alert delivery verified operational.
- **Rollback & Un-migrated Tenant Behavior:**
  - Un-migrated tenants (`enforcement_mode != 'pdp_strict'`) remain safely gated by Stage 0/2 controls during staged rollout, or are blocked from strict-only Authorization endpoints cleanly.
  - Instant rollback reverts `AUTHZ_ENFORCEMENT_MODE` / tenant rollout flag to `pdp_shadow_audit` or `bootstrap_only` without dropping Authorization audit logs or assignments.
  - **Critical Rule:** When a tenant IS in `pdp_strict` (or any service calling `require_permission` in strict mode) and PDP/Redis/Audit fails, the system **NEVER silently falls back to `ALLOW` or `is_bootstrap_owner`** — it fails closed with `503 AUTH_DEPENDENCY_UNAVAILABLE`.
- **Monitoring & Alerting:** Alert on PDP `5xx`/`503` rate `> 0.5%`, `bootstrap_status = 'failed'` or `.dlq` message count `> 0`, shadow parity mismatches `> 0`, and elevated `SOD`/`CROSS_TENANT`/`SERVICE_NAMESPACE_MISMATCH` denials.

---

## 12. Security Threat Model (STRIDE Summary)

| Threat | Vector | Control |
|---|---|---|
| **Spoofing** | Spoofed `X-Roles`, `X-AMR`, `subject` JSON in `/evaluate` | Gateway strips reserved headers; PDP cross-verifies `subject` & `amr` against EdDSA `X-Actor-Assertion` |
| **Cross-Service Impersonation** | `billing` calls `/evaluate` asserting `emr` ownership fields | `SERVICE_TRUST_REGISTRY` enforces allowed namespaces & attribute authority (`403 SERVICE_NAMESPACE_MISMATCH` / `ATTRIBUTE_AUTHORITY_DENIED`) |
| **Privilege Escalation** | `hospital_owner` assigns `platform` role, adds `break_glass:activate`, weakens SoD, or elevates self | Delegation ceiling, immutable protected roles/SoD/ABAC, no self-elevation/self-review, strict allowlist |
| **Redis Cache Poisoning / Stale Allow** | Redis wipe, eviction, or concurrent policy update serves old `ALLOW` | `authz:*` isolated namespace, `(tv, uv)` embedded keys, grant-bounded TTLs, fail-closed PG recovery, monotonic version reconciliation |
| **SQLi / GUC Tampering** | Public SQL attempts `set_config('app.internal_service', 'true', true)` or NULL tenant bypass | Dual roles (`svc_authz_runtime` / `svc_authz_internal`), hardened `SECURITY DEFINER` `search_path`, explicit `tenant_id IS NULL` platform policies |
| **Audit Bypass** | Break-glass activated when logging fails | Synchronous PG audit write inside transaction; failure aborts activation / sensitive `ALLOW` (`503`) |

---

## 13. Acceptance Criteria (16 Mandatory Testable Scenarios)

| # | Scenario | Preconditions | Action | Expected Result | Failure Behavior |
|---|---|---|---|---|---|
| **1** | **Cross-service authorization** | `encounter` & `patient` registered; `SERVICE_TRUST_REGISTRY` permits `encounter -> patient:record:read`; user holds `patient:record:read` in Tenant A | `encounter` calls `/evaluate` for `patient:record:read` with `tenant_id=A`, valid `X-Actor-Assertion` | `200`, `allowed=true` | Any namespace mismatch -> `403 SERVICE_NAMESPACE_MISMATCH` |
| **2** | **Unauthorized ownership assertion** | `billing` is NOT owner of `clinical_note` | `billing` calls `/evaluate` asserting `resource.type="clinical_note"`, `assigned_user_ids=[user]` | `403 ATTRIBUTE_AUTHORITY_DENIED` (never `allowed=true`) | Unregistered/unowned resource attrs rejected |
| **3** | **Hospital-owner escalation prevention** | User holds `hospital_owner` in Tenant A | User tries assigning a `platform` or `system` role, or creating role with `platform:*` / `break_glass:activate`, or modifying mandatory SoD/ABAC | `403 PROTECTED_ROLE_ASSIGNMENT_FORBIDDEN` / `DELEGATION_CEILING_EXCEEDED` / `PROTECTED_POLICY_IMMUTABLE` | Role/assignment/policy unmodified |
| **4** | **Delegation ceiling enforcement** | Delegated admin holds `{tenant:branch:read, create}` only | Admin attempts `POST /roles` including `tenant:membership:revoke` or tries assigning role containing unheld permission | `403 DELEGATION_CEILING_EXCEEDED` | Role/assignment rejected |
| **5** | **Redis stale-ALLOW prevention** | User caches `ALLOW` at `tv=1, uv=1` in `authz:snap:...`; role revoked -> `uv=2` (`"revoked"`) | Replay request with same JWT + `X-Tenant-Context` before TTL expiry | `403 PERMISSION_DENIED` (old snapshot key `uv1` orphaned) | Never serves cached `tv1`/`uv1` after bump |
| **6** | **Redis partial-loss recovery without impacting Auth/Tenant** | Auth `revoked:sid:*` & Tenant `tctx:*` keys exist alongside `authz:*` keys | Targeted delete of `authz:*` keys only (`DEL authz:*`) -> user calls PDP & Auth/Tenant | Auth & Tenant Redis keys intact; PDP recovers from PG & reconstructs `authz:*` only; revoked assignments stay `DENY` | Never executes `FLUSHALL`; never affects unrelated keys |
| **7** | **PG authoritative version recovery** | DB `policy_versions=5`; Redis has stale `authz:tver="v:7"` (from prior rollback) or loses `authz:tver` | Admin updates policy or PDP evaluates under empty/mismatched Redis | Authoritative PG evaluated; reconciled `version >= 8`; old snapshots invalid | No stale `ALLOW` ever served |
| **8** | **Platform RLS isolation** | Platform assignment (`tenant_id=NULL`) & Tenant A roles exist | Tenant A user/session (`app.current_tenant_id=A`) queries `roles`, `role_assignments`, `abac_policies` directly via `svc_authz_runtime` | Zero `platform` (`tenant_id IS NULL`) rows visible or writable | Missing/empty context without platform assignment -> `0` rows |
| **9** | **`SECURITY DEFINER` & dual-role boundaries** | `svc_authz_runtime` active connection | Execute `set_config('app.internal_service', 'true', true)` and query cross-tenant rows, `processed_events`, or spoof `search_path` | Cross-tenant returns `0` rows; `processed_events`/`policy_versions` raises `ProgrammingError`; function ignores session `search_path` | Runtime cannot self-elevate or hijack function resolution |
| **10** | **Tenant scope verification** | Active Tenant A, active Branch B1, Branch B2, Dept D1 (bound to B1) | `authorization` calls `POST /internal/v1/tenant/scope/verify` for `(A, B2, D1)` (branch mismatch) and inactive branch; and unauthenticated caller calls endpoint | `(A, B2, D1)` returns `409 DEPARTMENT_BRANCH_MISMATCH`; inactive branch -> `403 BRANCH_INACTIVE`; missing `X-Service-Authorization` -> `401` | Assignment blocked; fails closed `503` if Tenant unreachable |
| **11** | **`amr` propagation & MFA gate** | Permission `billing:refund:approve` has `requires_mfa=True`; user holds role; token1 has `amr=["pwd"]`, token2 has `amr=["pwd","mfa"]`, token3 omits `amr` | Request via Gateway -> PDP with each token (plus spoofed `X-AMR: mfa` header) | Spoofed `X-AMR` stripped; token1 & token3 (`amr` missing) -> `403 MFA_REQUIRED`; token2 -> `200 ALLOW` | Missing/untrusted `amr` never passes MFA |
| **12** | **Mandatory audit failure behavior** | DB fault injected on `authorization.decision_logs` insert (e.g., revoked/read-only failure simulation) | Trigger Break-Glass activation or `is_sensitive=True` evaluation | `503 AUDIT_PERSISTENCE_FAILED`; Break-Glass session rolled back; sensitive `ALLOW` aborted | Never grants break-glass or sensitive `ALLOW` unaudited |
| **13** | **Break-glass precedence** | Active break-glass (`<=240m`) on Patient P in Branch B1; user lacks care-team assignment; Explicit `DENY` exists on `export` | User requests `emr:clinical_note:read` (Patient P, B1), `emr:clinical_note:read` (B2), and `patient:record:export` | Patient P in B1 -> `200 ALLOW` (audit logged); Patient P in B2 -> `403 BRANCH_SCOPE_MISMATCH`; `export` -> `403 ABAC_EXPLICIT_DENY`; non-clinical user activating break-glass -> `403` | Cannot bypass tenant, branch ceiling, `DENY`, MFA, or SoD |
| **14** | **Bootstrap-owner duplicate event handling** | Hospital onboarded (`tenant.membership.granted.v1` `is_bootstrap_owner=True`) | Deliver same `event_id` twice AND deliver retry after `POST /internal/v1/authorization/bootstrap-owner` | `hospital_owner` created once (`processed_events` deduplicates), `bootstrap_status='completed'`, zero duplicate assignments | Duplicate events cleanly no-op; transient errors retry + DLQ |
| **15** | **Strict-mode rollout & rollback** | Hospital migrated with `bootstrap_only -> pdp_shadow_audit -> pdp_strict` | Verify pre-checks, switch to `pdp_strict`, then execute rollback to `pdp_shadow_audit`/`bootstrap_only` | Before backfill, `pdp_strict` gate refuses activation; in `pdp_strict`, `require_permission` enforces RBAC/ABAC; rollback restores prior mode cleanly | Never enables `pdp_strict` automatically or silently skips missing backfill |
| **16** | **PDP outage & fail-closed behavior** | Tenant in `pdp_strict` (or domain service calling `require_permission`); `authorization` container stopped / unreachable | User (even `hospital_owner`) attempts `POST /api/v1/tenant/branches` | `503 AUTH_DEPENDENCY_UNAVAILABLE` | **Never** falls back to `ALLOW` or `is_bootstrap_owner` when PDP fails in strict mode |

---

## 14. Recommended Implementation Sequence & Dependencies

- **Depends on:** Module 0 (BASE), Module 1 (`auth` — `amr` already in JWT, `auth.user.status_changed.v1`), Module 2 (`tenant` — `TenantContextToken`, outbox events, `/internal/v1/tenant/scope/verify` to be added cleanly in Phase E).
- **Execution Phases (Do NOT begin until PRD v1.2 is approved):**
  1. Phase A: Shared `amr` propagation in `ActorContext` / `security.py`, expanded `RESERVED_INTERNAL_HEADERS`, Gateway `authorization/` + `platform/*` isolation, and `backend/common/authorization.py` PEP (`require_permission`).
  2. Phase B: `authorization` service structure, dual-role `0001_initial_authorization_schema` (`svc_authz_runtime`, `svc_authz_internal`), hardened `SECURITY DEFINER`, explicit platform RLS, seeded `system` roles + curated `hospital_owner` allowlist.
  3. Phase C: Safe ABAC AST evaluator, `SERVICE_TRUST_REGISTRY`, 8-step PDP, mandatory synchronous audit persistence, and version-fenced `authz:*` Redis cache + PG recovery.
  4. Phase D: Public & internal PAP/PDP routes, Subset Delegation & Static/Dynamic SoD, Break-Glass workflow, RabbitMQ consumers (`auth` + `tenant` events).
  5. Phase E: Tenant `/internal/v1/tenant/scope/verify`, onboarding outbox convergence, backfill script, `AUTHZ_ENFORCEMENT_MODE` staged rollout, and Docker Compose wiring.
  6. Phase F: Complete unit, negative security, dual-role RLS, Alembic downgrade/upgrade, Redis targeted recovery, and live Docker Compose E2E verification across all 16 acceptance criteria.
