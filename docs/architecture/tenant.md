# UHMS — PRD 02: Tenant Management (`tenant`)

**Document Version:** 1.2 (Finalized Architecture & Security Specification)  
**Module:** Module 2 — Tenant Management (`tenant`)  
**Target Implementation Branch:** `module/tenant` (from `dev`)  
**Baseline Alignment:** UHMS Backend Architecture v1.0 & Phase 0 / `auth` (`backend/common/security.py`, `backend/shared/context.py`, `backend/common/database.py`, `backend/common/outbox.py`)  
**Owned PostgreSQL Schema:** `tenant`  
**PostgreSQL Roles:** `svc_tenant_runtime` (public API pool) and `svc_tenant_internal` (internal endpoints/workers pool), both `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, non-owner  
**Priority:** Critical  
**Implementation Status:** PRD Finalized — Pending Approval to Begin Implementation

---

## 1. Objective & Strict Service Boundaries

Establish the authoritative multi-hospital, multi-branch organizational domain (`tenant`) for UHMS while preserving strict security, database, and microservice isolation.

- **`tenant` Owns:**
  - Hospital registration, profiles, licensing/quota metadata (`subscription_tier`, `max_branches`, `max_users`, `license_expires_at`), and tenant lifecycle (`provisioning`, `active`, `suspended`, `archived`).
  - Hospital numbering rule configuration (`mrn`, `encounter`, `invoice`, `lab_order`, `rx` format templates).
  - Branches (`main`, `satellite`, `clinic`), departments, and physical hierarchy (`buildings`, `floors`, `wards`, `rooms`).
  - User-to-hospital (`tenant_memberships`) and user-to-branch (`branch_memberships`) access bindings.
  - Signed `TenantContextToken` issuance (`POST /api/v1/tenant/context/select`) and internal context verification.
- **Preserves `auth` Boundary (Zero Identity/Crypto Duplication):**
  - References `auth.users.id` solely as immutable `UUID` values with **no cross-schema PostgreSQL foreign keys**.
  - Never stores passwords, credentials, login sessions, or user access/refresh tokens.
  - Reuses Phase 0 primitives from [security.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/security.py), [context.py](file:///c:/Users/yanku/Documents/UHMS/backend/shared/context.py), [database.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/database.py), [outbox.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/outbox.py), [models.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/models.py), [exceptions.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/exceptions.py), and [logging.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/logging.py).
- **Preserves `authorization` Boundary (Module 3):**
  - `tenant` proves **active organizational lifecycle and user membership**, not RBAC/ABAC roles or permission policies.
  - Zero `roles`, `permissions`, `role_bindings`, or policy tables belong in `tenant`.
  - Uses a minimal, explicitly bounded temporary `is_bootstrap_owner` guard (§4.3) solely until Module 3 (`authorization`) supersedes it.

---

## 2. Cryptographic Tenant Context & Separate JWKS

### 2.1 Independent Auth & Tenant JWKS Validation
- `tenant` maintains its own Ed25519 signing keypair (`TENANT_JWT_PRIVATE_KEY_PEM`, `TENANT_JWT_KEY_ID`, `TENANT_JWT_PUBLIC_KEYS_JSON` for zero-downtime key rotation) and exposes public keys at `GET /api/v1/tenant/.well-known/jwks.json` (`Cache-Control: public, max-age=300`).
- Gateway loads **two independent `JWKSKeyStore` instances**:
  - `auth_jwks_store` (`AUTH_JWKS_URL`): Validates user `Authorization: Bearer <access_jwt>` (`alg=["EdDSA"]`, `iss="uhms-auth"`, `aud="uhms-api"`, `token_type="access"`).
  - `tenant_jwks_store` (`TENANT_JWKS_URL`): Validates `X-Tenant-Context` (`alg=["EdDSA"]`, `iss="uhms-tenant"`, `aud="uhms-gateway"`, `token_type="tenant_context"`).
- Keys are never interchangeable across Auth and Tenant token types. Any unknown `kid`, mismatched `iss`/`aud`/`token_type`, or non-`EdDSA` algorithm is rejected (`401`/`403`).

### 2.2 `X-Tenant-Context` Token Claims & Exact Session Binding
Issued by `POST /api/v1/tenant/context/select` only after live PostgreSQL verification of hospital status, branch status (if applicable), and active membership:

| Claim | Value / Format | Validation Requirement |
|---|---|---|
| `iss` | `"uhms-tenant"` | Exact match against `TENANT_JWT_ISSUER` |
| `aud` | `"uhms-gateway"` | Restricted strictly to Gateway edge validation |
| `token_type` | `"tenant_context"` | Exact match required |
| `sub` | `str(user_id)` | Must equal Auth Access JWT `sub` |
| `sid` | `str(session_id)` | Must equal Auth Access JWT `sid` |
| `tenant_id` | `str(tenant_id)` | Active hospital UUID |
| `branch_id` | `str(branch_id) \| None` | Active branch UUID (`None` permitted ONLY when `all_branches=True`) |
| `ver` | `int` (`>= 1`) | Exact `membership_version` at issuance |
| `jti` | `UUID` | Unique token identifier for explicit revocation |
| `iat`, `exp` | Unix timestamps | Short-lived TTL (`TENANT_CONTEXT_TTL_SECONDS`, default `900s`, range `60s–900s`) |

---

## 3. Membership Revocation, Reactivation & Redis/DB Consistency

### 3.1 Membership Version Validation & Reactivation Lifecycle
To ensure **stale pre-suspension tokens never resurrect after reactivation** while newly reactivated users can immediately obtain a fresh context:

- **Primary Stale-Token Mechanism (`membership_version`):**
  Every `tenant.tenant_memberships` row stores an integer `membership_version` (starting at `1`), atomically incremented in PostgreSQL (`membership_version = membership_version + 1`) on every security-relevant membership change:
  - Membership suspended or removed
  - Membership **reactivated**
  - `all_branches` toggled (`True` <-> `False`)
  - Explicit `branch_memberships` added or removed
- **Single Atomic Membership Gate Key in Redis (`tctx:gate:{tenant_id}:{user_id}`):**
  - On **suspend / remove:** Set `tctx:gate:{tenant_id}:{user_id} = "revoked"` with `EX = TENANT_CONTEXT_TTL_SECONDS`. Gateway rejects any `X-Tenant-Context` for `(tenant_id, user_id)` with `403 MEMBERSHIP_REVOKED`.
  - On **version bump while active or reactivation:** Set `tctx:gate:{tenant_id}:{user_id} = "min_ver:{new_ver}"` with `EX = TENANT_CONTEXT_TTL_SECONDS`.
    - Pre-existing/pre-suspension tokens (`tctx.ver < new_ver`) fail immediately with `403 TENANT_CONTEXT_STALE`.
    - Newly selected context tokens after reactivation (`tctx.ver == new_ver`) pass immediately (`new_ver >= new_ver`).
- **Tenant & Branch Gate Keys in Redis (`tctx:tenant_gate:{tenant_id}`, `tctx:branch_gate:{branch_id}`):**
  - On hospital suspend/archive or branch deactivate/maintenance: set `"revoked"` (`EX = TENANT_CONTEXT_TTL_SECONDS`).
  - On hospital/branch reactivation: set `"active_since:{unix_ts}"` (`EX = TENANT_CONTEXT_TTL_SECONDS`). Gateway verifies `tctx.iat >= active_since`, blocking pre-suspension tokens while allowing newly issued tokens immediately.
- **Explicit Token Clearance (`/context/clear`):** Sets `revoked:tctx:{jti} = "1"` with TTL = remaining lifetime ($\le 900$s).
- **Cleanup & Bounded Memory:** Every Redis gate/revocation key carries `EX = TENANT_CONTEXT_TTL_SECONDS` (matching the hard cryptographic max `exp` of `TenantContextToken`). Once TTL expires, all matching JWTs are already cryptographically expired, requiring zero background garbage collection. Redis persistence (AOF) is required in production so active revocations survive broker restarts.

### 3.2 Redis / PostgreSQL Consistency, Over-Revocation & Reconciliation
- **Transaction Order for Lifecycle / Membership Mutations:**
  1. Execute PostgreSQL update + `tenant.outbox_events` insert and call `await db_session.flush()`.
  2. Write the Redis gate key (`tctx:gate:...` / `tctx:tenant_gate:...` / `tctx:branch_gate:...`).
     - If Redis is unreachable, **fail closed immediately with `503 AUTH_DEPENDENCY_UNAVAILABLE`** and roll back the PostgreSQL transaction so stale permissions are never left active.
  3. Call `await db_session.commit()`.
- **Safe Over-Revocation (Redis Succeeds, DB Commit Fails):**
  - If `db_session.commit()` raises after Redis was already written with `"revoked"` or `"min_ver:{candidate}"`, Redis temporarily holds a stricter gate (for at most `TENANT_CONTEXT_TTL_SECONDS`), **safely rejecting contexts rather than permitting unauthorized access**.
  - **Self-Healing Reconciliation on `/context/select`:** When a user with an `active` PostgreSQL membership requests `POST /api/v1/tenant/context/select`, `tenant` reads `tctx:gate:{tenant_id}:{user_id}`. If Redis holds a `min_ver` strictly higher than DB `membership_version` (from a previously rolled-back DB commit), `tenant` atomically advances DB `membership_version = redis_min_ver + 1`, updates Redis to `min_ver:{redis_min_ver + 1}`, and issues a valid token at that reconciled version. Earlier stale tokens remain dead.
  - **Retry Behavior:** Failed `PATCH`/`DELETE`/`lifecycle` mutations surface `503` (transient Redis/DB failure) or standard error envelopes cleanly for idempotent caller retry; RabbitMQ consumers (`auth.user.status_changed.v1`) do not `ack` until both DB and Redis succeed, relying on `RETRY_BACKOFF_SECONDS = (5, 30, 120)` and `.dlq` dead-lettering.

---

## 4. Onboarding, Context Scope & Temporary Authorization

### 4.1 Hospital Onboarding Idempotency (Pre-`platform` Service)
1. Trusted internal onboarding caller provisions initial owner in `auth` (`POST /internal/v1/auth/users`).
2. Caller invokes `POST /internal/v1/tenant/hospitals` with `X-Service-Authorization` (`aud="tenant"`) and a **mandatory `Idempotency-Key` header** (`422` if omitted).
3. Persist idempotency ledger in **`tenant.onboarding_idempotency`** (`idempotency_key` UNIQUE, `request_hash` SHA-256 of canonical payload, `hospital_id` UUID, `response_snapshot` JSONB, `created_at`):
   - **Exact Replay:** Matching `idempotency_key` + matching `request_hash` returns the exact original provisioned result (`hospital`, initial `branch`, `bootstrap_owner` membership) with zero duplicate database writes.
   - **Payload Mismatch:** Matching `idempotency_key` + different `request_hash` raises `409 IDEMPOTENCY_KEY_CONFLICT`.
   - **Uniqueness Serialization:** Active hospital `code` uniqueness (`ix_hospitals_code_uq`) prevents race duplicates (`409 TENANT_CODE_CONFLICT`).

### 4.2 Tenant-Wide Branchless Context (`all_branches=True`, `branch_id=None`) vs Branch Validation
- **`all_branches = True`:** User may select either a specific active `branch_id` OR branchless tenant-wide context (`branch_id = None`).
- **`all_branches = False`:** User may ONLY select an active `branch_id` explicitly listed in `tenant.branch_memberships`. Selecting `branch_id = None` is strictly rejected (`403 BRANCH_CONTEXT_REQUIRED`).
- **Downstream & Tenant-Service Branch Resource Enforcement:**
  - Any route operating on a **branch-owned resource** (`departments` with `branch_id != None`, `buildings`, `floors`, `wards`, `rooms`, branch-scoped operational updates, and future clinical/billing branch workflows) MUST:
    1. When `actor.branch_id is not None`: enforce `target_branch_id == actor.branch_id` (`403 BRANCH_SCOPE_MISMATCH`).
    2. When `actor.branch_id is None` (`all_branches=True` tenant-wide context): extract `target_branch_id` from the request/resource and look up the branch within RLS (`tenant_id = actor.tenant_id`).
    3. **Enforce Active Branch Status:** Reject operations on non-active branches (`status != 'active'` or `deleted_at IS NOT NULL`) with `403 BRANCH_INACTIVE` (only explicit tenant-admin branch management `PATCH /api/v1/tenant/branches/{branch_id}` may modify/reactivate an inactive branch under `is_bootstrap_owner`).
  - Therefore, a tenant-wide (`branch_id=None`) context **never bypasses inactive branch restrictions**.

### 4.3 Temporary `is_bootstrap_owner` Guard (To Be Replaced by Module 3)
Until **Module 3 (`authorization`)** delivers full RBAC/ABAC:
- Writes to hospital configuration (`PATCH /current`), numbering configs, branches, departments, facility hierarchy, and memberships require active membership **plus** `is_bootstrap_owner == True`.
- **Anti-Escalation Constraints:**
  1. `is_bootstrap_owner=True` can ONLY be assigned during internal service onboarding (`POST /internal/v1/tenant/hospitals`). Public APIs cannot grant, modify, or revoke `is_bootstrap_owner`.
  2. Public membership APIs cannot assign `all_branches=True` unless the caller holds both `is_bootstrap_owner=True` and `all_branches=True`; callers restricted to specific branches can only grant access within their own accessible branches.
  3. Zero RBAC/ABAC tables or role hierarchies are added in `tenant`. Module 3 replaces this temporary guard cleanly.

---

## 5. Gateway Route Classification & Edge Security Matrix

Gateway (`backend/gateway/routes.py`) enforces strict route classification before forwarding any `/api/v1/*` call:

| Classification | Path Patterns | Edge Requirements | Missing Context / Failure Action |
|---|---|---|---|
| **1. Public** | `/health*`, `/api/v1/gateway/info`, `/api/v1/info`, `/api/v1/ping`, `/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/password/forgot`, `/api/v1/auth/password/reset`, `/api/v1/auth/.well-known/jwks.json`, `/api/v1/tenant/.well-known/jwks.json` | Rate limits on auth recovery/login; `X-Tenant-Context` stripped and ignored | `429` / `503` (fail closed when rate-limited Redis down) |
| **2. Authenticated Global** | `/api/v1/auth/logout`, `/api/v1/auth/logout-all`, `/api/v1/auth/me`, `/api/v1/auth/sessions*`, `/api/v1/auth/password/change`, `/api/v1/tenant/my-tenants`, `/api/v1/tenant/context/select`, `/api/v1/tenant/context/clear` | Valid Auth JWT + fail-closed Redis session revocation (`revoked:sid:{sid}`); `tenant_id=None, branch_id=None` in `ActorContext` (except `/context/clear` validating context if present) | `401 AUTH_UNAUTHENTICATED` / `503 AUTH_DEPENDENCY_UNAVAILABLE` |
| **3. Authenticated Tenant-Scoped** | `/api/v1/tenant/current`, `/api/v1/tenant/branches*`, `/api/v1/tenant/departments*`, `/api/v1/tenant/buildings*`, `/api/v1/tenant/floors*`, `/api/v1/tenant/wards*`, `/api/v1/tenant/rooms*`, `/api/v1/tenant/numbering-configs*`, `/api/v1/tenant/memberships*` *(and future tenant-scoped prefixes)* | Valid Auth JWT + **mandatory** valid `X-Tenant-Context` (`sub`/`sid` match) + fail-closed Redis (`revoked:sid`, `tctx:gate`, `tctx:tenant_gate`, `tctx:branch_gate`, `revoked:tctx`) | **Fail closed:** `403 TENANT_CONTEXT_REQUIRED` if missing; `401`/`403` on mismatch/revoked/stale; `503` if Redis down |
| **4. Blocked Internal** | `/internal/*`, `/api/v1/internal/*`, unmatched `/gateway/*` | Blocked unconditionally at Gateway | `404 NOT_FOUND` |

- **Header Trust Rule:** Raw client-supplied `X-Tenant-ID`, `X-Branch-ID`, `X-User-ID`, `X-Session-ID`, `X-Actor-Type`, `X-Service-Authorization`, `X-Actor-Assertion`, and untrusted `X-Tenant-Context` are stripped on every outbound upstream request. Downstream services derive identity/tenant/branch solely from verified `X-Service-Authorization` and `X-Actor-Assertion`.

---

## 6. Database Schema, Composite Constraints & Hardened RLS (`tenant`)

All tables live in `tenant` (`backend/services/tenant/alembic.ini`, `version_table_schema="tenant"`).

### 6.1 Tables & Same-Tenant / Same-Branch Composite Integrity
- `tenant.hospitals`: `id` PK, `code` (unique lower active), `name`, `legal_name`, `status` (`provisioning`/`active`/`suspended`/`archived`), `timezone`, `country_code`, `currency_code`, `subscription_tier`, `max_branches`, `max_users`, `license_expires_at`, `settings` JSONB, `deleted_at`, timestamps.
- `tenant.branches`: `id` PK, `tenant_id` FK -> `hospitals.id`, `code`, `name`, `branch_type` (`main`/`satellite`/`clinic`), `status` (`active`/`inactive`/`maintenance`), `timezone`, `is_primary` (single primary branch partial UQ per tenant), `address` JSONB, `deleted_at`. **Composite UQ:** `(tenant_id, id)`.
- `tenant.departments`: `id` PK, `tenant_id`, optional `branch_id`, `code`, `name`, `department_type`, `is_active`, `deleted_at`. **Composite FK:** `(tenant_id, branch_id)` -> `branches(tenant_id, id)` (`MATCH SIMPLE`). **Composite UQ:** `(tenant_id, id)`.
- `tenant.buildings`: `id` PK, `tenant_id`, `branch_id`, `code`, `name`, `is_active`. **Composite FK:** `(tenant_id, branch_id)` -> `branches(tenant_id, id)`. **Composite UQ:** `(tenant_id, branch_id, id)`.
- `tenant.floors`: `id` PK, `tenant_id`, `branch_id`, `building_id`, `floor_number`, `name`, `is_active`. **Composite FK:** `(tenant_id, branch_id, building_id)` -> `buildings(tenant_id, branch_id, id)`. **Composite UQ:** `(tenant_id, branch_id, id)`.
- `tenant.wards`: `id` PK, `tenant_id`, `branch_id`, `floor_id`, optional `department_id`, `code`, `name`, `ward_type`, `is_active`. **Composite FKs:** `(tenant_id, branch_id, floor_id)` -> `floors(tenant_id, branch_id, id)` and `(tenant_id, department_id)` -> `departments(tenant_id, id)`, plus DB trigger enforcing `department.branch_id IS NULL OR department.branch_id = NEW.branch_id`. **Composite UQ:** `(tenant_id, branch_id, id)`.
- `tenant.rooms`: `id` PK, `tenant_id`, `branch_id`, `ward_id`, `room_number`, `room_type`, `capacity` (`>= 1`), `is_active`. **Composite FK:** `(tenant_id, branch_id, ward_id)` -> `wards(tenant_id, branch_id, id)`.
- `tenant.numbering_configs`: `id` PK, `tenant_id` FK -> `hospitals.id`, `entity_type`, `prefix`, `separator`, `padding_length`, `include_branch_code`, `include_year`, `reset_frequency`; UQ `(tenant_id, entity_type)`.
- `tenant.tenant_memberships`: `id` PK, `tenant_id` FK -> `hospitals.id`, `user_id` UUID (`auth.users` ref), `status` (`invited`/`active`/`suspended`/`removed`), `all_branches` BOOL, `is_bootstrap_owner` BOOL, `membership_version` INT (`>= 1`). **Composite UQ:** `(tenant_id, id)`, active user UQ `(tenant_id, user_id) WHERE status != 'removed'`.
- `tenant.branch_memberships`: `id` PK, `tenant_id`, `membership_id`, `branch_id`, `is_default` BOOL. **Composite FKs:** `(tenant_id, membership_id)` -> `tenant_memberships(tenant_id, id)` and `(tenant_id, branch_id)` -> `branches(tenant_id, id)`; UQ `(membership_id, branch_id)`.
- `tenant.onboarding_idempotency`: `idempotency_key` String(128) PK, `request_hash` String(64), `hospital_id` UUID, `response_snapshot` JSONB, `created_at`.
- `tenant.outbox_events` (`OutboxEventMixin`) & `tenant.processed_events` (`ProcessedEventMixin`).

### 6.2 Hardened Dual-Role Separation & RLS Policies
- **Separate Non-Owner Roles (`svc_tenant_runtime` & `svc_tenant_internal`):** Both are `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, non-owner of `tenant` schema/tables, denied access to `public`, `base`, and `auth`. Legacy `svc_tenant` is retired (`NOLOGIN`).
- **Separate Connection Pools & App-Layer Guard (`allow_internal_service=False` on runtime pool):**
  - Public routes use `app.state.db_manager` (`svc_tenant_runtime`, `internal_service=False` enforced).
  - Internal routes (`get_internal_db_session` gated by EdDSA `require_service_identity`) and background workers use `app.state.internal_db_manager` (`svc_tenant_internal`, `internal_service=True`).
- **Strict Role-Scoped `FORCE ROW LEVEL SECURITY`:**
  - `svc_tenant_runtime` policies **never** inspect `app.internal_service`, and `svc_tenant_runtime` holds **zero privileges** on `tenant.onboarding_idempotency` or `tenant.processed_events`, and no `INSERT`/`DELETE` privileges on `tenant.hospitals`.
  - `svc_tenant_internal` policies require `NULLIF(current_setting('app.internal_service', true), '') = 'true'` so blank internal sessions also fail closed.

---

## 7. APIs, Outbox Events & Acceptance Criteria

### 7.1 Endpoints
- **Public / Discovery / Context (`/api/v1/tenant/*`):** `GET /.well-known/jwks.json`, `GET /my-tenants`, `POST /context/select`, `POST /context/clear`
- **Tenant-Scoped (`/api/v1/tenant/*`, mandatory `X-Tenant-Context` at Gateway):** `GET/PATCH /current`, `GET/PUT /numbering-configs*`, `GET/POST/PATCH /branches*`, `GET/POST/PATCH /departments*`, `GET/POST/PATCH /buildings*`, `/floors*`, `/wards*`, `/rooms*`, `GET/POST/PATCH/DELETE /memberships*`
- **Internal Only (`/internal/v1/tenant/*`, blocked at Gateway):** `POST /hospitals` (requires `Idempotency-Key`), `PATCH /hospitals/{tenant_id}/lifecycle`, `GET /hospitals/{tenant_id}`, `POST /context/verify`

### 7.2 Events (`tenant.outbox_events`)
- **Published:** `tenant.hospital.registered.v1`, `tenant.hospital.lifecycle_changed.v1`, `tenant.hospital.settings_updated.v1`, `tenant.branch.created.v1`, `tenant.branch.updated.v1`, `tenant.department.created.v1`, `tenant.department.updated.v1`, `tenant.membership.granted.v1`, `tenant.membership.updated.v1`, `tenant.membership.revoked.v1`, `tenant.context.selected.v1`.
- **Consumed:** `auth.user.status_changed.v1` (via `tenant.processed_events` + `uhms.events.dlx` `.dlq`).

### 7.3 Acceptance Criteria
1. `tenant` Alembic migrations run cleanly (`0001_initial_tenant_schema` -> `0003_tenant_dual_roles`), creating `svc_tenant_runtime` and `svc_tenant_internal`, composite FKs, branch-department trigger, and role-scoped `FORCE ROW LEVEL SECURITY`.
2. Onboarding idempotency returns the identical provisioned graph for matching `Idempotency-Key` + payload hash and rejects key reuse with mismatched payload (`409`).
3. Membership revocation/reactivation bumps `membership_version`, writes Redis `tctx:gate`, keeps all pre-suspension tokens rejected, and enables immediate fresh context selection upon reactivation.
4. `all_branches=True` (`branch_id=None`) enforces active branch checks on branch-owned resources and cannot bypass inactive branch restrictions; `all_branches=False` rejects branchless contexts (`403`).
5. Gateway enforces 4-tier route classification, independent Auth & Tenant JWKS verification, fail-closed missing context (`403`) & Redis outages (`503`), and header sanitization.
6. All unit, RLS/composite constraint, Redis outage/reconciliation, and live Docker Compose integration tests pass (`0` failures, `0` skipped); `frontend/` remains untouched.
