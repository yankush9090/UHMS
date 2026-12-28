# UHMS — PRD 04: Platform Management (`platform`)

**Document ID:** PRD-04-PLATFORM-MANAGEMENT  
**Document Version:** 1.2 (Final Pre-Implementation Specification — MFA Step-Up, RLS/PDP & Dependency Plan)  
**Verified Baseline Commit:** `origin/dev` @ `c0ac7dfa961828e6aa33eb0c64a094e08cd56ae8` (PR #8 merged: `feature/frontend-docker` @ `2bd57df`)  
**Module:** Module 4 — Platform Management (`platform`)  
**Proposed Implementation Branch:** `module/platform` (to be created from `dev` after PRD approval)  
**Target Integration Branch:** `dev`  
**Priority:** Critical  
**Service Name:** `platform` (`backend/services/platform/`)  
**Owned PostgreSQL Schema:** `platform`  
**PostgreSQL Roles:** `svc_platform_runtime` (Gateway-forwarded Platform Operator API pool) and `svc_platform_internal` (internal APIs & background workers), both `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`, non-owner  

---

## Changes from v1.0 to v1.1 (Independent Review Remediation)

| # | Area | Revision Applied in v1.1 |
|---|---|---|
| **1** | **PostgreSQL RLS & Service Identity Separation (§4.2, §5)** | Separated `platform` tables into **3 distinct RLS categories** (Global Platform Tables, Tenant-Attributed Control-Plane Tables, and Worker/Internal-Only Tables) with explicit per-table `USING` / `WITH CHECK` clauses, `ENABLE + FORCE ROW LEVEL SECURITY`, default-deny semantics, and pooled `set_config(..., true)` isolation. Clarified that `app.internal_service=true` is **never** proof of service identity; service authentication relies solely on EdDSA `X-Service-Authorization` (`verify_service_token` + `ServiceKeyBinding`) at the FastAPI boundary before selecting `internal_db_manager`. |
| **2** | **Operator Identity, Role Sync & MFA Freshness (§1.2, §3 FR-A, §5)** | Eliminated ambiguity in operator role provisioning by specifying exact internal `authorization` prerequisites (`POST/DELETE /internal/v1/authorization/platform/assignments`), kept `platform_operators` strictly free of credentials/RBAC rules, added Auth suspension/session-revocation coordination, and added **MFA freshness (`mfa_verified_at` / `AUTH_MFA_FRESHNESS_SECONDS`)** requirements (`403 MFA_STEP_UP_REQUIRED`) for high-risk mutations. |
| **3** | **Subscription & Financial Integrity (§3 FR-E, §4.1)** | Added an explicit **No Payment Processing** boundary distinguishing recorded **administrative settlements** from third-party gateway payments, added persisted financial idempotency (`ledger_idempotency_key` + `request_hash` uniqueness), defined ISO 4217 currency matching, `Decimal` `ROUND_HALF_UP` minor-unit proration, invoice/charge/payment/credit/refund/void state invariants under `SELECT ... FOR UPDATE`, and anti-double-accounting constraints. |
| **4** | **Downstream Entitlement Enforcement & Precedence (§3 FR-F, §6.2)** | Replaced plain cache deletion with **version-fenced Redis keys (`plat:ever:{tenant_id}`, `plat:killswitch:{flag_key}`, `plat:entitlements:{tenant_id}:v{ver}`)** bounded by override expiry TTL; defined downstream enforcement (`backend/common/entitlements.py` `require_entitlement`), fail-closed `503 ENTITLEMENT_DEPENDENCY_UNAVAILABLE` during outages, and the invariant that **Authorization `ALLOW` never overrides a disabled commercial entitlement or kill switch**. |
| **5** | **Cross-Service Prerequisites, Event Ordering & Step-0 Onboarding (§1.2, §3 FR-C, §6.3)** | Audited every Auth, Tenant, Authorization, and Gateway endpoint directly against `origin/dev` (including adding `"platform"` to `authorization` `internal_get_tenant_rollout`). Added **Step-0 pre-commit** of `onboarding_workflows` before external HTTP calls so deterministic sub-keys (`onboard:{wf_id}:*`) always recover after crashes, added `/abort` compensation, and added `source_lifecycle_version` ordering guards for event consumers. |
| **6** | **Explicit Negative Security Tests (§8.1–§8.2)** | Expanded acceptance criteria to **18 scenarios** explicitly covering all 9 required negative security tests (forged internal context, missing signed service assertions, cross-tenant access, platform operator accessing clinical/tenant data, stale entitlement cache, duplicate financial transactions, last-super-admin removal, audit write failure, and partial onboarding recovery). |
| **7** | **Interactive MFA Step-Up Contract, RLS-vs-PDP Boundary & Exact Build Plan (§4.3, §5.1, §8.2, §9)** | Defined full Auth-owned interactive TOTP MFA enrollment, AES-256-GCM credential encryption, single-use challenges, non-refreshable `mfa_verified_at`, replay/manipulation/refresh-bypass defenses, explicit separation between Auth (`auth`) and Platform (`platform`), explicit Global/Tenant RLS vs. PDP boundary rules, 2 MFA step-up negative acceptance tests (`#19–#20`), and exact 5-stage cross-service implementation sequence (`§9`). |

---

## 1. Objective, Verified Baseline & Strict Service Boundaries

### 1.1 Objective
Establish the enterprise **Platform Control Plane** (`platform`) for the Universal Hospital Management System (UHMS). The `platform` microservice empowers verified **UHMS Super Admins / Platform Operators** to govern global platform settings, provision and manage platform operator lifecycles, orchestrate crash-safe multi-service hospital onboarding, govern tenant lifecycle transitions, administer SaaS subscription plans and auditable financial ledgers (administrative settlements only; no payment gateway processing), manage feature flags and commercial entitlements, enforce usage quotas, compute cross-tenant analytics/revenue rollups, and maintain an immutable PHI-free administrative audit trail.

### 1.2 Verified Existing Contracts vs. New Prerequisites (`origin/dev` @ `c0ac7df`)
Every existing endpoint/contract below was verified directly in the `origin/dev` repository; unimplemented endpoints required by Module 4 are explicitly separated as **New Prerequisites**:

| Service | Verified Implemented in `origin/dev` | New Prerequisites Required in `module/platform` |
|---|---|---|
| **Auth (`auth`)** ([routes.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/auth/routes.py), [service.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/auth/service.py), [models.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/auth/models.py)) | `POST /internal/v1/auth/users` (`InternalProvisionUserRequest` + optional `Idempotency-Key`; emits `auth.user.registered.v1`); `POST /internal/v1/auth/users/{user_id}/unlock` (emits `auth.user.status_changed.v1`). Access JWT (`_mint_access_token`) emits `iss`, `aud`, `sub`, `sid`, `jti`, `iat`, `exp`, `token_type="access"`, `amr`, `ver` *(currently hardcodes `amr=["pwd"]` in `login()`/`refresh_tokens()` and has no MFA factors/challenges or `mfa_verified_at`)*. | 1. **Full Auth MFA Step-Up Prerequisite (§5.1):** Add `auth.user_mfa_factors`, `auth.mfa_recovery_codes`, `auth.mfa_challenges`, plus `amr` & `mfa_verified_at` on `auth.sessions`; implement TOTP enrollment/challenge/verify endpoints (`/api/v1/auth/mfa/*`), AES-256-GCM secret storage (`AUTH_MFA_ENCRYPTION_KEY`), replay-protected single-use challenges, and non-refreshable `mfa_verified_at` propagation in Access JWT -> `ActorContext` -> `X-Actor-Assertion`.<br>2. `GET /internal/v1/auth/users/lookup` (`?email=` or `?user_id=`, non-secret `UserPublic`, `platform`-restricted).<br>3. `PATCH /internal/v1/auth/users/{user_id}/status` (`active`/`suspended`/`deactivated`, revokes `auth.sessions` + Redis `revoked:sid:{sid}`, emits `auth.user.status_changed.v1`, `Idempotency-Key`). |
| **Tenant (`tenant`)** ([routes.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/tenant/routes.py), [service.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/tenant/service.py)) | `POST /internal/v1/tenant/hospitals` (`InternalOnboardHospitalRequest`, mandatory `Idempotency-Key`, emits `tenant.hospital.registered.v1` & `tenant.membership.granted.v1`); `GET /internal/v1/tenant/hospitals/{tenant_id}`; `PATCH /internal/v1/tenant/hospitals/{tenant_id}/lifecycle` (`InternalLifecycleRequest`, emits `tenant.hospital.lifecycle_changed.v1`, updates Redis `tctx:tenant_gate`); `PUT /internal/v1/tenant/hospitals/{tenant_id}/rollout` (`("authorization", "platform")` already allowed); `Hospital` enforces `max_branches` & `max_users` (`QUOTA_EXCEEDED`). | 1. `PATCH /internal/v1/tenant/hospitals/{tenant_id}/limits` (`caller.service_name == "platform"`, `Idempotency-Key`, updates `subscription_tier`, `max_branches`, `max_users`, `license_expires_at`, enforces active count check unless explicit override).<br>2. `GET /internal/v1/tenant/hospitals/{tenant_id}/usage` (`caller.service_name == "platform"`, returns authoritative active `branches_count` & `memberships_count`).<br>3. Consume `platform.subscription.limits_updated.v1` for eventual-consistency convergence. |
| **Authorization (`authorization`)** ([routes.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/authorization/routes.py), [seed.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/authorization/seed.py), [service.py](file:///c:/Users/yanku/Documents/UHMS/backend/services/authorization/service.py)) | Seeds `platform_super_admin`, `platform:rbac:manage`, `platform:hospital:provision`, `platform:hospital:lifecycle` (`is_platform_only=True`, `requires_mfa=True`, `is_sensitive=True`). Exposes `/api/v1/authorization/platform/*` (`GET/POST /assignments`, `GET/PATCH /tenants/{id}/rollout`, `POST /dlq/replay`, Gateway-only), `POST /internal/v1/authorization/bootstrap-owner` (allows `"platform"`), `POST /internal/v1/authorization/dlq/replay` (allows `"platform"`), `POST /internal/v1/authorization/permissions/sync`, `GET /internal/v1/authorization/tenants/{id}/rollout` *(allows `("tenant", "gateway", "authorization")` only)*. | 1. Add `"platform"` to `SERVICE_TRUST_REGISTRY` (`owned_resource_types` + `allowed_permission_namespaces={"platform"}`) & `svc-platform-*` in `SERVICE_PUBLIC_KEYS_JSON`.<br>2. Allow `"platform"` on `GET /internal/v1/authorization/tenants/{id}/rollout`.<br>3. Add `POST /internal/v1/authorization/platform/assignments` and `DELETE /internal/v1/authorization/platform/assignments/{user_id}` (allows `("platform", "authorization")`, bumps `subject_versions` & Redis `authz:uver`).<br>4. Sync expanded `platform:*` permission catalogue (`operator`, `config`, `hospital`, `subscription`, `entitlement`, `quota`, `analytics`, `audit`) + platform operator roles (`platform_ops`, `platform_billing_admin`, `platform_support_readonly`). |
| **Gateway (`gateway`)** ([routes.py](file:///c:/Users/yanku/Documents/UHMS/backend/gateway/routes.py), [config.py](file:///c:/Users/yanku/Documents/UHMS/backend/gateway/config.py)) | Routes `auth/`, `tenant/`, `authorization/`, `info`, `ping`. Rejects `X-Tenant-Context` on `authorization/platform/*` (`403 TENANT_CONTEXT_NOT_ALLOWED`). Strips `RESERVED_INTERNAL_HEADERS`. Blocks `/internal/*` and `/api/v1/internal/*` (`404`). | 1. Add `PLATFORM_SERVICE_URL` (`http://platform-service:8000`) to `GatewaySettings` & `GET /api/v1/gateway/info`.<br>2. Route `platform/` -> `"platform"`.<br>3. Reject `X-Tenant-Context` (`403 TENANT_CONTEXT_NOT_ALLOWED`) & enforce `"mfa" in actor.amr` (`403 MFA_REQUIRED`) on `platform/*`.<br>4. Forward `mfa_verified_at` in signed `X-Actor-Assertion` and apply stricter `platform` admin mutation rate limit. |
| **Shared / Common (`common`, `shared`)** ([security.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/security.py), [authorization.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/authorization.py), [database.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/database.py)) | `ServiceKeyBinding`, `require_service_identity`, `AuthorizationClient`/`require_permission`, `DatabaseManager`, `OutboxEventMixin`, `ProcessedEventMixin`, `RabbitMQManager` (`DlqReplayClaim`), `redact_sensitive_data()`. | 1. Extend `ActorContext` & assertion helpers with `mfa_verified_at: int | None = None`.<br>2. Add `backend/common/entitlements.py` (`EntitlementClient`, `require_entitlement`) for fail-closed downstream commercial entitlement enforcement. |

### 1.3 Strict Service Ownership & Clinical Isolation Matrix

| Concern | `auth` | `tenant` | `authorization` | `platform` | Clinical / Domain Services |
|---|---|---|---|---|---|
| Passwords, MFA `amr`/`mfa_verified_at`, sessions, Access JWTs, lockout | **Owns** | None | Reads `ActorContext` | Orchestrates onboarding/unlock/status via internal API only | Reads `ActorContext` |
| Hospitals, branches, departments, facilities, memberships, `X-Tenant-Context` | None | **Owns** | Consumes events & `/scope/verify` | Orchestrates onboarding/lifecycle/limits via internal API; syncs local `hospital_directory` | Validates active branch via `tenant` |
| Roles, permissions, ABAC AST, SoD, Break-Glass, `decision_logs`, `platform` role assignments | None | None | **Owns** | Enforces via `require_permission`; triggers `bootstrap-owner` & internal platform role sync | Enforces via `require_permission` |
| Platform operator metadata, global non-secret config, onboarding workflow state, SaaS plans/subscriptions/admin ledger, feature flags/entitlements, usage/quotas, platform analytics, `platform_audit_logs` | None | None | None | **Owns** | Queries/enforces entitlements via `require_entitlement` |
| Patient demographics, EMR, clinical orders, pharmacy, lab, hospital patient billing | None | None | None | **Strictly Forbidden** (zero clinical endpoints, zero PHI, blocked from tenant-scoped clinical routes) | **Owns** |

> **Architectural Invariant:** `platform` NEVER executes cross-schema SQL (`auth`, `tenant`, `authorization`, `base`) and NEVER grants its operators access to hospital clinical/patient endpoints (which require a hospital `X-Tenant-Context` + valid hospital role/assignment, explicitly rejected on platform operator workflows).

---

## 2. Architecture Overview & Service Interactions

```mermaid
flowchart LR
    Client["Super Admin UI / CLI"] -->|"Bearer Auth JWT (amr contains 'mfa' + mfa_verified_at); NO X-Tenant-Context"| GW["API Gateway (:8080)"]
    GW -->|"Strips client X-* headers; rejects X-Tenant-Context (403); verifies JWT & MFA; signs X-Service-Authorization + X-Actor-Assertion (aud=platform)"| PlatAPI["Platform Runtime API (/api/v1/platform/*)"]

    subgraph PlatformSvc["Platform Management Service (:8004, schema: platform)"]
        PlatAPI -->|"require_permission('platform:*')"| AuthzPEP["Authorization PEP"]
        PlatAPI --> PlatCore["Platform Domain Services"]
        PlatCore -->|"Pool: svc_platform_runtime (allow_internal_service=False)"| PG[("PostgreSQL: platform schema\n18 Tables + ENABLE & FORCE RLS")]
        PlatInt["Internal API (/internal/v1/platform/*)\nGated by X-Service-Authorization + caller allowlist"] -->|"Pool: svc_platform_internal (trusted app boundary)"| PG
        Workers["Workers (Outbox Relay, Event Consumer, Rollups)"] -->|"Pool: svc_platform_internal"| PG
        PlatCore <-->|"Shared Redis (plat:* keys ONLY)"| Redis[("Shared Redis")]
        PlatInt <--> Redis
    end

    AuthzPEP -->|"POST /internal/v1/authorization/evaluate"| AuthzSvc["Authorization (:8003)"]
    PlatCore -->|"POST /users, GET /lookup, PATCH /status"| AuthSvc["Auth (:8001)"]
    PlatCore -->|"POST /hospitals, PATCH /lifecycle, PATCH /limits, GET /usage"| TenantSvc["Tenant (:8002)"]
    PlatCore -->|"POST /bootstrap-owner, POST/DELETE /platform/assignments"| AuthzSvc
    DomSvc["Future Clinical/Billing Services"] -->|"require_entitlement() -> plat:ever / /internal/v1/platform/tenants/{id}/entitlements"| PlatInt
    Workers <-->|"uhms.events / uhms.events.dlx (.dlq + .quarantine)"| RMQ[("RabbitMQ")]
```

---

## 3. Functional Requirements (FR-A through FR-I)

### FR-A: Super Admin & Platform Operator Management (Zero Identity/RBAC Duplication)
1. **Strict Scope of `platform.platform_operators`:**
   - Stores ONLY platform-control operational metadata: `id` (UUID), `auth_user_id` (immutable UUID ref to `auth.users.id`, unique where `deleted_at IS NULL`), `display_name`, non-secret `work_email_snapshot` (synchronized for directory display only; Auth remains authoritative for email/login), `operator_category` (`super_admin` | `platform_ops` | `billing_admin` | `support_readonly`), `status` (`invited` | `active` | `suspended` | `deactivated`), `mfa_required=True`, `notes`, `invited_by`, `suspended_by`, `suspended_at`, `created_at`.
   - **Zero credential storage, zero passwords, zero session tokens, zero local RBAC permission tables.** All platform permissions and role grants (`platform_super_admin`, `platform_ops`, `platform_billing_admin`, `platform_support_readonly`) reside solely in `authorization`.
2. **Cross-Service Provisioning Flow (`POST /api/v1/platform/operators`):**
   - Requires `Idempotency-Key` (`422` if omitted), verified `"mfa" in actor.amr`, fresh `mfa_verified_at` (`<= AUTH_MFA_FRESHNESS_SECONDS`), and `authorization` PDP approval (`platform:operator:manage`).
   - Resolves or creates global identity via `auth` (`GET /internal/v1/auth/users/lookup` or `POST /internal/v1/auth/users` with deterministic idempotency sub-key; never accepts or logs existing user credentials).
   - Commits `platform_operators`, `platform_audit_logs`, and `outbox_events` (`platform.operator.provisioned.v1`), and assigns the mapped `platform` role via `POST /internal/v1/authorization/platform/assignments`. Failure to commit role assignment leaves operator status in `invited`/`pending_rbac` for idempotent retry rather than silently leaving stale permissions.
3. **Suspension, Deactivation & Revocation Across All Services (`PATCH /api/v1/platform/operators/{id}/status`):**
   - **Anti-Self-Modification:** An operator **cannot** suspend, deactivate, or demote themselves (`403 SELF_MODIFICATION_FORBIDDEN`).
   - **Last Super Admin Guard:** Under row lock (`SELECT ... FOR UPDATE` across active `operator_category = 'super_admin'` rows), blocking suspension or deactivation if `active_super_admins <= 1` (`409 LAST_SUPER_ADMIN_PROTECTED`). Same guard applies if a `platform_super_admin` role revocation in `authorization` would remove the last active `super_admin`.
   - **Triple-Service Revocation Sequence:**
     1. Update `platform_operators.status` + audit log + `outbox_events` (`platform.operator.status_changed.v1`).
     2. Revoke platform assignments in `authorization` (`DELETE /internal/v1/authorization/platform/assignments/{user_id}` -> bumps `subject_versions` & writes `authz:uver:00000000-0000-0000-0000-000000000000:{user_id} = "revoked"`).
     3. Suspend/revoke active login sessions in `auth` (`PATCH /internal/v1/auth/users/{user_id}/status` -> sets `revoked:sid:{sid}` in Redis & revokes refresh tokens).
   - **Inbound Sync:** Consumes `auth.user.status_changed.v1`; if an operator's global Auth account is locked or disabled outside `platform`, `platform_operators.status` mirrors `suspended` cleanly and prevents reactivation while `auth.users.status != 'active'`.
4. **MFA Freshness Policy for High-Risk Actions:**
   - Every `/api/v1/platform/*` endpoint requires `"mfa" in actor.amr` and rejects `X-Tenant-Context`.
   - **High-Risk Operations** (operator creation/suspension/reactivation, global config updates on `security`/`quotas`, irreversible hospital `archived` transition, emergency `kill_switch_active` toggle, subscription plan/quota override, financial ledger adjustment/void, DLQ replay) additionally verify **MFA freshness**: `now - actor.mfa_verified_at <= AUTH_MFA_FRESHNESS_SECONDS` (default `900s` / 15 minutes). Missing or stale `mfa_verified_at` returns `403 MFA_STEP_UP_REQUIRED` (forcing fresh MFA verification in `auth`).

### FR-B: Global Platform Configuration & Settings
- `platform.platform_settings` stores typed non-secret operational parameters (`key`, `category`, `value_type`, `value_json`, `is_public`, `is_runtime_mutable`, `version` optimistic locking) with immutable `platform_setting_history`.
- Strict secret-pattern rejection (`*secret*`, `*password*`, `*private_key*`, `*dsn*`, `*api_key*`, `-----BEGIN *PRIVATE KEY-----`) returns `422 SECRET_STORAGE_FORBIDDEN`.
- Mutations bump `plat:settings:ver` / delete `plat:settings:{key}` in Redis (failing closed `503` if Redis unreachable) and emit `platform.setting.updated.v1`.

### FR-C: Crash-Safe Hospital Onboarding Orchestration
1. **Mandatory Step-0 Pre-Commit (Guarantees Deterministic Recovery):**
   - `POST /api/v1/platform/hospitals/onboard` requires `Idempotency-Key` (`422` if omitted), `platform:hospital:provision`, fresh MFA, and valid payload.
   - Canonical request SHA-256 hash **strictly excludes plaintext bootstrap password** (or hashes non-secret metadata only) and **Step 0** checks/inserts `platform.onboarding_workflows` (`id=wf_id`, `status='initiated'`, `current_step='step_1_auth'`) and **commits Step 0 to PostgreSQL BEFORE making any downstream HTTP call**.
   - **Why Step 0 Must Commit First:** If the process crashes immediately after `auth` creates the user (Step 1) or `tenant` creates the hospital (Step 2) before Step 1/2 checkpoint commit, `wf_id` already exists in PostgreSQL. Replaying the same `Idempotency-Key` or calling `/resume` reuses the exact same deterministic sub-keys (`onboard:{wf_id}:auth`, `onboard:{wf_id}:tenant`, `onboard:{wf_id}:authz`), causing downstream idempotent endpoints to return the already-created IDs cleanly with **zero duplicate users, hospitals, or memberships**.
2. **State Transitions & Compensation (`/resume` & `/abort`):**
   - Checkpoints: `initiated -> auth_provisioned -> tenant_provisioned -> authz_provisioned -> completed` (or `failed_retryable` with `failed_step`, `failure_code`, `retry_count`).
   - **Existing Auth Identity Protection:** If `auth` lookup finds an existing email, onboarding rejects `409 IDENTITY_ALREADY_EXISTS` unless `allow_existing_owner_user=True` is explicitly provided (never exposing credentials and never silently attaching someone else's account).
   - **Manual Abort (`POST /api/v1/platform/onboarding-workflows/{id}/abort`):** If a failed workflow cannot be completed, `/abort` transitions `failed_retryable -> aborted_compensated` (if `tenant_id` was already created, calls `PATCH /internal/v1/tenant/hospitals/{tenant_id}/lifecycle` -> `archived` with reason `"onboarding_aborted"`, emits `platform.onboarding.aborted.v1`, and audits).

### FR-D: Hospital Lifecycle & Quota Governance
- Mirrors `TenantStatus` (`provisioning`, `active`, `suspended`, `archived`), invokes `PATCH /internal/v1/tenant/hospitals/{tenant_id}/lifecycle`, enforces confirmation code (`confirmation_code == hospital.code`) + fresh MFA for terminal `archived`, supports `POST .../trial/extend`, and updates `platform.hospital_directory`.

### FR-E: SaaS Subscription Management & Financial Audit Ledger (No Payment Processing)
> **Strict Financial Scope Boundary:** Module 4 manages SaaS subscription plans, recurring billing periods, administrative invoices, and an immutable accounting ledger. **Module 4 does NOT implement payment-gateway integration, card/bank processing, or automated payment capture.** All recorded settlements (`entry_type='payment'`) represent verified **administrative settlement records** entered by authorized `billing_admin` / `super_admin` operators with mandatory external `payment_reference` metadata, clearly distinguished in schemas (`settlement_source='admin_manual'`). Live gateway transactions remain reserved for a future Payment Integration module.

1. **Currency & Rounding Rules:**
   - All monetary amounts (`monthly_price_minor`, `annual_price_minor`, `contracted_price_minor`, `subtotal_minor`, `discount_minor`, `tax_minor`, `total_minor`, `amount_paid_minor`, `ledger.amount_minor`) are **`BIGINT` integers in currency minor units** (e.g., INR paise $10^{-2}$, USD cents $10^{-2}$, JPY yen $10^0$ — governed by an explicit ISO 4217 `CURRENCY_MINOR_EXPONENTS` map).
   - **Single-Currency Subscription/Invoice Invariant:** A subscription, its invoices, and its ledger entries MUST share identical `currency_code` (`DB CHECK` / service validation); cross-currency conversions are forbidden inside ledger arithmetic. Changing currency requires cancelling/closing the prior billing period and opening a new subscription contract.
   - **Deterministic Proration Formula:** Computed using Python `decimal.Decimal` with `ROUND_HALF_UP` to exact integer minor units (`0` decimals):
     $$\text{prorated\_minor} = \text{int}\left(\left(\frac{\Delta\text{price\_minor} \times \text{remaining\_seconds}}{\text{period\_seconds}}\right).\text{quantize}(1, \text{ROUND\_HALF\_UP})\right)$$
     Upgrades with `effective_at='immediate'` generate a positive proration `charge` invoice; downgrades default to `effective_at='period_end'` unless current usage (`branches_active`, `users_active`) fits within the lower tier's quotas (`409 QUOTA_EXCEEDED` otherwise).
2. **Invoice, Payment, Credit, Refund & Void Relationships (Row-Locked Integrity):**
   - `subscription_invoices`: `total_minor = subtotal_minor - discount_minor + tax_minor` (`CHECK` constraint; `subtotal_minor >= 0`, `discount_minor >= 0`, `discount_minor <= subtotal_minor`, `tax_minor >= 0`).
   - `subscription_ledger_entries` (strictly immutable append-only: `INSERT` + `SELECT` only; `UPDATE`/`DELETE` revoked on ALL runtime & internal roles and blocked by PostgreSQL `BEFORE UPDATE OR DELETE` protection trigger!):
     - `entry_type` values & sign invariants:
       - `charge`: creates receivable obligation on invoice issuance (`status='open'`).
       - `payment`: administrative settlement (`settlement_source='admin_manual'`, requires `payment_reference`), increases `invoice.amount_paid_minor` (`> 0`).
       - `credit_adjustment`: non-cash promotional/goodwill credit applied toward invoice balance (`> 0`).
       - `refund_adjustment`: administrative reversal/refund ledger record against a prior `payment` (`target_ledger_entry_id` FK -> self, cannot exceed original `payment` minus prior refunds, decreases net collected revenue and adjusts invoice status cleanly to `partially_refunded` / `refunded`).
       - `void_reversal`: permitted ONLY while `amount_paid_minor == 0` on `open`/`draft` invoices; transitions invoice to `void`.
   - **Anti-Double-Accounting & Duplicate Payment Guards:**
     1. Every mutating financial endpoint (`POST /invoices`, `POST /invoices/{id}/payments`, `POST /invoices/{id}/credits`, `POST /invoices/{id}/refunds`, `POST /invoices/{id}/void`, `POST .../change-plan`) requires `Idempotency-Key` (`422` if missing), persisted atomically in `subscription_ledger_entries.idempotency_key` (`UNIQUE NOT NULL`) and `subscription_invoices.idempotency_key` (`UNIQUE`) with canonical `request_hash` verification (`409 IDEMPOTENCY_KEY_CONFLICT` on payload mismatch).
     2. Row lock order: lock `hospital_subscriptions` first (`FOR UPDATE`), then `subscription_invoices` (`FOR UPDATE`) — deterministic lock hierarchy prevents deadlocks and concurrent overpayment (`amount_paid_minor + new_payment > total_minor` -> `422 OVERPAYMENT_NOT_ALLOWED`).
     3. Subscription status transitions (`trialing`/`past_due`/`grace_period` -> `active`) occur ONLY inside the same transaction after confirming **zero remaining overdue unpaid invoices** (`open`/`partially_paid` past `due_at`).

### FR-F: Commercial Feature Entitlements, Precedence & Downstream Enforcement
1. **Deterministic Precedence Order (Highest to Lowest):**
   1. Global flag absent, `is_active == False`, OR `kill_switch_active == True` -> `enabled = False` (`KILL_SWITCH_ACTIVE`).
   2. Hospital `hospital_directory.lifecycle_status in ('suspended', 'archived')` OR expired suspended subscription -> `enabled = False` (`TENANT_INACTIVE`).
   3. Active unexpired `tenant_feature_overrides` (`expires_at IS NULL OR expires_at > now()`) -> `override.enabled` (`TENANT_OVERRIDE`).
   4. Active subscription's `plan_entitlements` entry -> `plan_entitlement.enabled` (`PLAN_ENTITLEMENT`).
   5. Global `feature_flags.default_enabled` or deterministic SHA-256 `(tenant_id:flag_key)` bucket `< rollout_percentage` -> (`GLOBAL_ROLLOUT` / `GLOBAL_DEFAULT`).
2. **Version-Fenced Redis Cache & Outage Behavior (`plat:*` prefix only):**
   - Keys:
     - `plat:ever:{tenant_id}` -> `"v:{entitlement_version}"` (`TTL = 300s`).
     - `plat:killswitch:{flag_key}` -> `"1"` if `kill_switch_active` (`TTL = 300s`).
     - `plat:entitlements:{tenant_id}:v{ver}` -> immutable JSON map `{flag_key: {enabled, quota_limit, reason}}` (`TTL = min(300s, earliest_override_expiry_seconds)`, never cached if expiring within `2s`).
   - On every mutation (flag toggle, kill switch, plan entitlement, override, subscription status, tenant lifecycle): PG increments `entitlement_version` under lock -> updates Redis `plat:ever:{tenant_id}` / `plat:killswitch:{flag_key}` (failing closed `503` + PG rollback if Redis down) -> commits PG -> emits `platform.entitlements.updated.v1`.
3. **Authorization vs. Entitlement Invariant & Downstream Direct Enforcement:**
   - **Rule:** **`authorization` PDP (`ALLOW`) NEVER overrides a disabled commercial entitlement or active kill switch.** RBAC governs user capability; `platform` governs commercial/operational availability. **Both** gates must pass.
   - **Downstream Service Enforcement (`backend/common/entitlements.py`):** Domain services (`tenant` future gated features, `pharmacy`, `emr`, `billing`, `ai`) wrap module endpoints with `require_entitlement("module.<name>.enabled")` alongside `require_permission(...)`:
     - `EntitlementClient` attaches `X-Service-Authorization` (`aud="platform"`) and checks Redis (`plat:killswitch` + `plat:ever` + `plat:entitlements:v{ver}`) or falls back to `GET /internal/v1/platform/tenants/{tenant_id}/entitlements`.
     - **Fail-Closed Outage Behavior:** If Redis is unreachable OR `platform` is unreachable without a verified, unexpired version-fenced bundle -> downstream module endpoints **fail closed with `503 ENTITLEMENT_DEPENDENCY_UNAVAILABLE`**. If entitlement resolves `enabled=False` -> reject with `403 FEATURE_NOT_ENTITLED` (or `403 FEATURE_KILL_SWITCH_ACTIVE`).

### FR-G: Usage Tracking, Quota Governance & Event Ordering
- Tracks `branches_active`, `users_active`, and service-reported counters (`storage_bytes`, `api_calls_monthly`).
- Consumes `tenant.*` events with **ordering protection**: `hospital_directory` stores monotonic `source_lifecycle_version` (`BIGINT`), ignoring stale/out-of-order lifecycle events where `incoming.lifecycle_version <= source_lifecycle_version`. Usage counters reconcile authoritatively via `GET /internal/v1/tenant/hospitals/{tenant_id}/usage`.
- Operator quota overrides (`PATCH /api/v1/platform/hospitals/{tenant_id}/quotas`) require fresh MFA, persist `custom_max_*`, atomically update `tenant` via `PATCH /internal/v1/tenant/hospitals/{tenant_id}/limits`, write `platform_audit_logs`, and emit `platform.subscription.limits_updated.v1`.

### FR-H: Platform Analytics & Revenue Reporting
- Computes hospital counts, currency-segregated **MRR** (active/past_due/grace_period only; trialing/cancelled/expired/archived excluded; integer minor units), **ARR** (`12 * MRR`), collected net revenue (`SUM(payment) - SUM(refund_adjustment)` from `subscription_ledger_entries`), trial conversion rate, and logo churn rate strictly from `platform` tables (zero cross-schema joins).

### FR-I: Platform Administrative Audit Trail
- Synchronous transaction-bound writes to `platform.platform_audit_logs` on every mutating action and sensitive export; failure aborts transaction (`503 AUDIT_PERSISTENCE_FAILED`). `before_state` / `after_state` run through `common.logging.redact_sensitive_data()`; zero PHI, zero credentials.

---

## 4. Database Schema Design (`platform`) & Exact RLS Matrix

All 18 non-Alembic tables live in the `platform` schema (`backend/services/platform/alembic.ini`, `version_table_schema="platform"`, `include_object()`).

### 4.1 Table Ownership, Classification & Constraints (`18` Non-Alembic Tables)

| # | Table | Category | PK & Critical Constraints | Cross-Service / Ledger Rules |
|---|---|---|---|---|
| 1 | `platform_operators` | **Cat A: Global** | `id` UUID PK; `auth_user_id` UUID partial **UQ** (`deleted_at IS NULL`); `operator_category`, `status`, `mfa_required` (`TRUE`) | `auth_user_id` ref only (no cross-schema FK) |
| 2 | `platform_settings` | **Cat A: Global** | `id` UUID PK; `key` **UQ**; `category`, `value_type`, `value_json`, `is_public`, `is_runtime_mutable`, `version` (`>=1`) | Rejects secret patterns |
| 3 | `platform_setting_history` | **Cat A: Global (Immutable)** | `id` UUID PK; FK `setting_id -> platform_settings.id`; `version`, `previous_value`, `new_value`, `changed_by` | Append-only (`INSERT`+`SELECT`; PG trigger blocks `UPDATE`/`DELETE`) |
| 4 | `subscription_plans` | **Cat A: Global** | `id` UUID PK; `code` **UQ** (lower); `tier_rank`, `monthly_price_minor >= 0`, `annual_price_minor >= 0`, `currency_code`, `default_max_* >= 1`, `trial_days >= 0`, `is_active`, `is_public` | Soft-deactivate only when in use |
| 5 | `plan_entitlements` | **Cat A: Global** | `id` UUID PK; FK `plan_id -> subscription_plans.id`; **UQ** `(plan_id, feature_key)` | Tied to plan |
| 6 | `feature_flags` | **Cat A: Global** | `id` UUID PK; `key` **UQ**; `default_enabled`, `kill_switch_active`, `rollout_percentage` (`0..100`), `owner_service`, `version` (`>=1`) | Version-fenced in Redis (`plat:killswitch`) |
| 7 | `onboarding_workflows` | **Cat A: Global** | `id` UUID PK; `idempotency_key` **UQ**; `request_hash` String(64); `status`, `current_step`, `auth_user_id`, `tenant_id`, `subscription_id`, `response_snapshot` | Step-0 committed before external HTTP; password NEVER stored |
| 8 | `hospital_directory` | **Cat B: Tenant-Attributed** | `tenant_id` UUID PK; `code` **UQ**; `lifecycle_status`, `source_lifecycle_version` (`BIGINT >= 0`), `entitlement_version` (`BIGINT >= 1`), `authz_enforcement_mode`, `subscription_tier`, `max_branches`, `max_users` | Monotonic version-checked read projection |
| 9 | `hospital_subscriptions` | **Cat B: Tenant-Attributed** | `id` UUID PK; `tenant_id` (**partial UQ** `WHERE status NOT IN ('cancelled','expired')`); FK `plan_id`; `billing_cycle`, `currency_code`, `contracted_price_minor >= 0`, `version >= 1` | 7+ yrs retention |
| 10 | `subscription_invoices` | **Cat B: Tenant-Attributed** | `id` UUID PK; `invoice_number` **UQ**; `idempotency_key` **UQ**; FK `subscription_id`; `tenant_id`; `currency_code`; `CHECK total_minor = subtotal_minor - discount_minor + tax_minor`; `CHECK 0 <= amount_paid_minor <= total_minor` | Same `currency_code` as subscription |
| 11 | `subscription_ledger_entries` | **Cat B: Tenant-Attributed (Immutable)** | `id` UUID PK; `idempotency_key` **UQ NOT NULL**; `request_hash` String(64); FK `invoice_id`, `subscription_id`, self-FK `target_ledger_entry_id` (for refunds); `tenant_id`; `entry_type`; `settlement_source`; `amount_minor > 0`; `currency_code`; partial **UQ** `(currency_code, payment_reference)` where non-null | Strictly append-only (`INSERT`+`SELECT`; PG trigger blocks `UPDATE`/`DELETE` for ALL roles) |
| 12 | `tenant_feature_overrides` | **Cat B: Tenant-Attributed** | `id` UUID PK; `tenant_id`; FK `flag_id`; `enabled`, `quota_override`, `reason`, `expires_at`; **UQ** `(tenant_id, flag_id)` | Expiry clamped in Redis cache TTL |
| 13 | `tenant_usage_counters` | **Cat B: Tenant-Attributed** | `id` UUID PK; `tenant_id`, `metric_key`, `period_key`, `current_value >= 0`, `quota_limit`, `last_warned_pct`, `reconciled_at`; **UQ** `(tenant_id, metric_key, period_key)` | Reconciled against Tenant internal API |
| 14 | `usage_daily_snapshots` | **Cat B: Tenant-Attributed** | `id` UUID PK; `snapshot_date`, `tenant_id`, `metric_key`, `value`, `quota_limit`; **UQ** `(snapshot_date, tenant_id, metric_key)` | Historical analytical rollup |
| 15 | `platform_audit_logs` | **Cat B: Global/Tenant Audit (Immutable)** | `id` UUID PK; `correlation_id`, `actor_user_id`, `actor_session_id`, `actor_service`, `action`, `resource_type`, `resource_id`, `target_tenant_id` nullable, `outcome`, `before_state`, `after_state`, `ip_hash`, `created_at` | Strictly append-only (`INSERT`+`SELECT`; PG trigger blocks `UPDATE`/`DELETE`) |
| 16 | `outbox_events` | **Cat C: Worker / Infra** | `OutboxEventMixin`: `id` PK, `event_id` **UQ**, `event_name`, `tenant_id` nullable, `payload`, `status`, `attempts`, `next_attempt_at` | Runtime `INSERT`-only; relay via internal worker |
| 17 | `processed_events` | **Cat C: Worker / Infra** | `ProcessedEventMixin`: `event_id` PK, `event_name`, `processed_at` | Zero privileges for `svc_platform_runtime` |
| 18 | `dlq_replay_states` | **Cat C: Worker / Infra** | `message_fingerprint` PK, `queue_name`, `replay_count`, `status`, `last_claimed_by`, `quarantined_at` | Zero privileges for `svc_platform_runtime` |

### 4.2 Exact Dual-Role Architecture & Per-Table RLS Matrix

#### Application-Boundary Trust vs. PostgreSQL Enforcement
1. **`app.internal_service=true` Is NOT Authentication:**
   - Service identity is established **exclusively** by cryptographic EdDSA verification of `X-Service-Authorization` (`verify_service_token` + `ServiceKeyBinding` + per-route `caller.service_name` allowlist) at the FastAPI boundary ([security.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/security.py)).
   - Only after cryptographic service authentication (or inside trusted in-process background worker lifespans) may code request a session from `app.state.internal_db_manager` (`svc_platform_internal`).
   - `app.state.db_manager` (`svc_platform_runtime`, `allow_internal_service=False`) raises `RuntimeError` if `internal_service=True` is ever requested ([database.py](file:///c:/Users/yanku/Documents/UHMS/backend/common/database.py#L122-L125)), and **no `svc_platform_runtime` RLS policy ever inspects `app.internal_service`**.
2. **Transaction-Local Context & Default Denial:**
   - Every pooled session sets `set_config('app.current_tenant_id', ..., true)` and `set_config('app.current_user_id', ..., true)` (`is_local=true`), resetting automatically on commit/rollback so context never leaks across pooled connections.
   - All 18 tables execute `ALTER TABLE platform.<table> ENABLE ROW LEVEL SECURITY; ALTER TABLE platform.<table> FORCE ROW LEVEL SECURITY;` + `REVOKE ALL FROM PUBLIC;`. Unmatched contexts fail closed (`0` rows returned; writes rejected by PostgreSQL RLS violation).

#### Exact Role Grants & `USING` / `WITH CHECK` Matrix

| Table Group | `svc_platform_runtime` Grants | `svc_platform_runtime` RLS (`USING` & `WITH CHECK`) | `svc_platform_internal` Grants & Policy | Why RLS Is Required |
|---|---|---|---|---|
| **Cat A** (`platform_operators`, `platform_settings`, `subscription_plans`, `plan_entitlements`, `feature_flags`, `onboarding_workflows`) | `SELECT, INSERT, UPDATE` *(no `DELETE`)* | `NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL AND NULLIF(current_setting('app.current_user_id', true), '') IS NOT NULL` | `SELECT, INSERT, UPDATE, DELETE` (`USING` & `WITH CHECK`: `NULLIF(current_setting('app.internal_service', true), '') = 'true'`) | Prevents any pooled connection carrying a tenant context (`current_tenant_id != ''`) or unauthenticated anonymous context (`current_user_id = ''`) from reading/mutating global control-plane state. |
| **Cat B (Mutable)** (`hospital_directory`, `hospital_subscriptions`, `subscription_invoices`, `tenant_feature_overrides`, `tenant_usage_counters`, `usage_daily_snapshots`) | `SELECT, INSERT, UPDATE` *(or `SELECT, INSERT, UPDATE, DELETE` on `tenant_feature_overrides`)* | Same strict platform-context guard (`current_tenant_id IS NULL AND current_user_id IS NOT NULL`) — guarantees no tenant-scoped session can ever read/mutate cross-tenant billing, overrides, or directory data via runtime pool. | `SELECT, INSERT, UPDATE, DELETE` (`USING` & `WITH CHECK`: `NULLIF(current_setting('app.internal_service', true), '') = 'true'`) | Separates cross-tenant commercial/control records cleanly from any tenant-bound session; enforces fail-closed default denial when session GUCs are unset. |
| **Cat A/B (Immutable)** (`platform_setting_history`, `subscription_ledger_entries`, `platform_audit_logs`) | **`SELECT, INSERT` ONLY** (`REVOKE UPDATE, DELETE`) | `SELECT` & `INSERT` (`WITH CHECK`): `current_tenant_id IS NULL AND current_user_id IS NOT NULL` | `SELECT, INSERT` ONLY + **PostgreSQL `BEFORE UPDATE OR DELETE` trigger raising exception for ALL roles** | Guarantees tamper-evident financial accounting & compliance audit logs; neither runtime nor internal roles can rewrite ledger/audit history. |
| **Cat C (`outbox_events`)** | **`INSERT` ONLY** (`REVOKE SELECT, UPDATE, DELETE`) | `INSERT` (`WITH CHECK`): `current_tenant_id IS NULL AND current_user_id IS NOT NULL` | `SELECT, INSERT, UPDATE` (`NULLIF(current_setting('app.internal_service', true), '') = 'true'`) | Runtime handlers enqueue events inside their ACID transaction without reading/tampering other workers' pending outbox batches. |
| **Cat C (`processed_events`, `dlq_replay_states`)** | **ZERO PRIVILEGES** (`REVOKE ALL`) | **No runtime policy (`default deny`: 0 rows / permission denied)** | `SELECT, INSERT, UPDATE, DELETE` (`NULLIF(current_setting('app.internal_service', true), '') = 'true'`) | Isolates worker idempotency & DLQ replay ledger strictly to `svc_platform_internal`. |

### 4.3 Platform RLS vs. Authorization PDP Boundary (Why Both Exist)

1. **Why Platform Operators Use `tenant_id = NULL`:**
   - Hospital users operate strictly inside an organizational `tenant_id` selected via signed `X-Tenant-Context`. Platform Operators (`super_admin`, `platform_ops`, `billing_admin`, `support_readonly`) administer cross-tenant SaaS operations (`platform` schema) rather than a single hospital's clinical records.
   - Requiring `tenant_id IS NULL` (and unconditionally rejecting `X-Tenant-Context` at both Gateway and `platform` with `403 TENANT_CONTEXT_NOT_ALLOWED`) ensures an operator's session cannot leak or pivot into tenant-scoped clinical or Tenant Management endpoints.
2. **Authoritative Request Verification Order (Never RLS Alone):**
   - Before any SQL query executes against Global (`Cat A`) or Tenant-Attributed (`Cat B`) tables via `svc_platform_runtime`, requests pass through four sequential trust gates:
     1. **Gateway Edge:** Verifies Auth EdDSA JWT + fail-closed Redis `revoked:sid:{sid}` + `"mfa" in actor.amr` + rejects `X-Tenant-Context` (`403`) + strips `RESERVED_INTERNAL_HEADERS` -> mints short-lived `X-Service-Authorization` (`aud="platform"`) and `X-Actor-Assertion` (`aud="platform"`, `tenant_id=None`, `amr`, `mfa_verified_at`).
     2. **`platform` Dependency (`require_platform_operator`):** Cryptographically verifies Gateway signing key binding (`service_name == "gateway"`), `actor_type == "user"`, `user_id` & `session_id` non-null, `tenant_id is None`, `"mfa" in actor.amr`, and for high-risk mutations validates `mfa_verified_at` freshness (`now - mfa_verified_at <= AUTH_MFA_FRESHNESS_SECONDS`).
     3. **`authorization` PDP (`require_permission("platform:...")`):** Calls `POST /internal/v1/authorization/evaluate` with signed `X-Service-Authorization` + `X-Actor-Assertion` to verify the operator's active `platform` role assignment, permission, ABAC constraints, and MFA requirement.
     4. **PostgreSQL `svc_platform_runtime` Transaction:** Sets transaction-local `app.current_tenant_id = ''` and `app.current_user_id = '<user_uuid>'` (`set_config(..., true)`).
3. **Why RLS Is Defense-in-Depth (Not Identity or Super-Admin Authorization):**
   - PostgreSQL RLS inspects only transaction-local session GUCs (`app.current_tenant_id`, `app.current_user_id`) and DB role (`svc_platform_runtime` vs `svc_platform_internal`); **RLS does not parse JWTs, validate MFA timestamps, or know whether a user holds `platform_super_admin`**.
   - An authenticated regular user whose token lacks `X-Tenant-Context` has `tenant_id=None` and `user_id!=None` — the **Authorization PDP** blocks them with `403 PERMISSION_DENIED`. RLS provides an independent database containment wall so SQL bugs, pooled connection state, or leaked tenant contexts still fail closed inside PostgreSQL.
4. **How Direct SQL, Missing Context, Forged Context & Tenant-Bound Context Fail Closed:**
   - **Direct SQL (`PUBLIC` or other service roles):** `REVOKE ALL` across `platform` schema + tables raises `permission denied` (`ProgrammingError`).
   - **Missing Context on `svc_platform_runtime` (`app.current_user_id = ''` or unset):** `ENABLE + FORCE ROW LEVEL SECURITY` -> default-deny returns `0` rows on `SELECT` and rejects `INSERT`/`UPDATE`.
   - **Forged `app.internal_service = 'true'` on `svc_platform_runtime`:** Runtime policies never reference `app.internal_service`; `DatabaseManager.session(internal_service=True)` raises `RuntimeError` (`allow_internal_service=False`); `processed_events` & `dlq_replay_states` raise `ProgrammingError`.
   - **Tenant-Bound Context (`app.current_tenant_id = '<tenant_uuid>'`):** `current_tenant_id IS NULL` evaluates `FALSE` -> `0` rows returned and writes blocked across all Category A and Category B tables.

---

## 5. Security Architecture & Mandatory MFA Step-Up Contract

### 5.1 Complete Interactive MFA Step-Up Architecture (`auth` -> `gateway` -> `platform`)

> **Verified Current Baseline (`origin/dev`):** `backend/services/auth/service.py` currently hardcodes `amr=["pwd"]` in both `login()` and `refresh_tokens()` and stores no MFA factors, challenges, or `mfa_verified_at`. Implementing interactive TOTP MFA in `auth` is a **mandatory Phase 1 prerequisite** before `platform` deployment — never treat client headers or unsigned timestamps as MFA proof.

#### Strict Division of Responsibilities

| Responsibility | Owning Service | Must NEVER Be Done By `platform` |
|---|---|---|
| TOTP secret generation, AES-256-GCM encryption, recovery codes, challenge creation, RFC 6238 code verification, anti-replay tracking, `auth.sessions.mfa_verified_at` stamping, Access JWT signing | **`auth`** (`backend/services/auth/`) | `platform` never handles TOTP secrets, OTP codes, recovery codes, or JWT minting |
| Edge Auth JWT + `revoked:sid` check, stripping spoofed `X-AMR`/`X-User-ID`, checking `"mfa" in actor.amr`, forwarding `auth`-signed `amr` & `mfa_verified_at` inside `X-Actor-Assertion` | **`gateway`** (`backend/gateway/`) | `platform` never trusts raw client JWT claims directly without Gateway `X-Actor-Assertion` |
| Verifying Gateway-signed `X-Actor-Assertion` (`ServiceKeyBinding`), enforcing `mfa_verified_at` freshness (`<= AUTH_MFA_FRESHNESS_SECONDS`) for sensitive control-plane routes, delegating RBAC/MFA policy to `authorization` | **`platform`** (`backend/services/platform/`) & **`authorization`** PDP | `auth` does not decide which Platform endpoints require recent step-up |

#### Auth MFA Schema, Cryptography & Endpoints (Required in `auth` Migration `0002`)
1. **Enrollment & Encrypted Credential Storage (`auth.user_mfa_factors`, `auth.mfa_recovery_codes`):**
   - Supported factor type: **TOTP (RFC 6238, SHA-1/6 digits/30s period, ±1 step window `±30s`)** using `cryptography.hazmat.primitives.twofactor.totp.TOTP` (zero external dependency needed beyond `cryptography`).
   - `auth.user_mfa_factors`: `id`, `user_id` FK -> `auth.users.id`, `factor_type` (`'totp'`), `status` (`'pending_confirmation' | 'active' | 'revoked'`), `encrypted_secret` (AES-256-GCM ciphertext using dedicated `AUTH_MFA_ENCRYPTION_KEY`, `AUTH_MFA_ENCRYPTION_KID`, and AAD bound to `f"{user_id}:{factor_id}"` so ciphertexts cannot be transplanted between users!), `last_used_time_step` (`BIGINT`, monotonic floor preventing TOTP code replay within the same 30s window!).
   - `auth.mfa_recovery_codes`: single-use hashed (`SHA-256` with server pepper/HKDF or Argon2id) recovery codes marked `used_at` atomically under `SELECT ... FOR UPDATE`.
2. **Interactive MFA Flows (`/api/v1/auth/mfa/*`, Gateway Authenticated Global Routes):**
   - `POST /api/v1/auth/mfa/enroll` (Bearer JWT): Creates `pending_confirmation` TOTP factor, returns encrypted `otpauth://` provisioning URI **once** over TLS (never logged, never stored in plaintext).
   - `POST /api/v1/auth/mfa/enroll/confirm`: Verifies initial valid TOTP code + marks factor `active` + returns single-use recovery codes once.
   - `POST /api/v1/auth/mfa/challenge`: Generates short-lived single-use cryptographic `challenge_id` (`auth.mfa_challenges`, `TTL=180s`, `purpose='login' | 'step_up'`, `attempts=0`, `max_attempts=5`, `consumed_at=NULL`, bound to exact `user_id` & `session_id` for `step_up`). Also enforces Redis IP/user brute-force rate limit (fail-closed `503` if Redis down).
   - `POST /api/v1/auth/mfa/verify`: Supports either TOTP `code` OR single-use `recovery_code` (`purpose='login' | 'step_up'`) under `SELECT ... FOR UPDATE` on `(mfa_challenges, user_mfa_factors, sessions)`:
     - Validates unexpired, unconsumed challenge bound to caller `session_id` (for `step_up`).
     - If TOTP `code`: verifies strictly against `time_step > factor.last_used_time_step` (eliminates same-window TOTP replay!) and updates `last_used_time_step`. If `recovery_code`: hashes with server HMAC-SHA256 pepper (`AUTH_MFA_ENCRYPTION_KEY`-derived) / Argon2id and marks `recovery_row.used_at = now` atomically. Marks `challenge.consumed_at = now`.
     - Updates **`auth.sessions.amr = ["pwd", "mfa"]`** and **`auth.sessions.mfa_verified_at = now`** (authoritative server UTC timestamp!).
     - Mints a fresh EdDSA Access JWT carrying `"amr": ["pwd", "mfa"]` and **`"mfa_verified_at": int(now.timestamp())`** (and `"auth_time"`).
3. **Propagation, Freshness Validation & Anti-Bypass Guarantees:**
   - **Access JWT -> `ActorContext` -> `X-Actor-Assertion`:** `validate_user_access_token()` parses `mfa_verified_at` as an integer UTC timestamp, rejecting non-integer, negative, zero, or future timestamps (`mfa_verified_at > now + 30s` clock skew -> `401 AUTH_UNAUTHENTICATED`). Gateway copies `amr` and `mfa_verified_at` into `X-Actor-Assertion` (`aud="platform"`).
   - **Session Refresh Non-Bypass (`POST /api/v1/auth/refresh`):** `refresh_tokens()` reads `auth_session.amr` and `auth_session.mfa_verified_at` from PostgreSQL and **NEVER extends or refreshes `mfa_verified_at`**! Therefore, rotating an access token preserves `"mfa"` inside `amr` only if completed on that session, while `mfa_verified_at` ages monotonically until step-up is re-verified (`> AUTH_MFA_FRESHNESS_SECONDS` -> `403 MFA_STEP_UP_REQUIRED`).
   - **Timestamp Manipulation & Replay Protection:** Clients cannot forge `mfa_verified_at` (Gateway strips `RESERVED_INTERNAL_HEADERS`, `X-Actor-Assertion` is signed by `svc-gateway-*`, Access JWT is signed by `auth`). Single-use `mfa_challenges` + monotonic `last_used_time_step` + Redis `revoked:sid:{sid}` prevent challenge replay and code reuse.
   - **Outage Fail-Closed:** If Redis is unreachable during Auth MFA rate-limit/revocation check, or DB fails during challenge verification -> `503 AUTH_DEPENDENCY_UNAVAILABLE` (never minting `"mfa"` or fresh `mfa_verified_at` on error).

### 5.2 Remaining Core Security Controls (16-Point Summary)

1. **Gateway EdDSA Edge + Assertion Verification:** Gateway verifies client Access JWT (`EdDSA`, `iss="uhms-auth"`, `aud="uhms-api"`, fail-closed Redis `revoked:sid:{sid}`), signs `X-Service-Authorization` (`kid="svc-gateway-v*"`, `aud="platform"`) and `X-Actor-Assertion` (`aud="platform"`, containing `sub`, `sid`, `amr`, `mfa_verified_at`, `tenant_id=None`). Public routes reject non-Gateway callers (`403 PLATFORM_GATEWAY_REQUIRED`).
2. **Strict Tenant-Context Exclusion:** Gateway and `platform` reject any `/api/v1/platform/*` request carrying `X-Tenant-Context` (`403 TENANT_CONTEXT_NOT_ALLOWED`).
3. **Mandatory MFA + Freshness Enforcement:** All `/api/v1/platform/*` endpoints require `"mfa" in actor.amr` (`403 MFA_REQUIRED`). High-risk mutations additionally enforce `now - actor.mfa_verified_at <= AUTH_MFA_FRESHNESS_SECONDS` (`403 MFA_STEP_UP_REQUIRED`).
4. **Authorization PDP Integration & Service Trust:** All `/api/v1/platform/*` endpoints invoke `require_permission("platform:...")`; `"platform"` must be registered in `authorization.SERVICE_TRUST_REGISTRY`. Authorization `ALLOW` never overrides disabled commercial entitlements.
5. **Fail-Closed Dependencies:** Redis outage, `authorization` PDP outage, or missing verified entitlement state for commercially gated paths returns `503` (never defaulting to allow).
6. **Hardened Dual DB Roles & Force RLS:** Non-owner `svc_platform_runtime` / `svc_platform_internal`, `ENABLE + FORCE ROW LEVEL SECURITY`, append-only triggers on ledgers/audit, zero `app.internal_service` trust in runtime policies.
7. **Header Sanitization:** Gateway strips all `RESERVED_INTERNAL_HEADERS` (`X-User-ID`, `X-Session-ID`, `X-Tenant-ID`, `X-Branch-ID`, `X-AMR`, `X-Roles`, `X-Service-Authorization`, `X-Actor-Assertion`, `X-Tenant-Context`, etc.).
8. **Anti-Self-Modification & Last-Super-Admin Lockout Protection:** Operators cannot modify/suspend themselves (`403`); last active `super_admin` cannot be suspended/deactivated/demoted (`409`).
9. **Internal Route Isolation & Caller Allowlists:** `/internal/*` and `/api/v1/internal/*` return `404` at Gateway; `/internal/v1/platform/*` requires `X-Service-Authorization` (`aud="platform"`) and explicit per-endpoint `caller.service_name` allowlist.
10. **Strict Idempotency Enforcement:** Mandatory `Idempotency-Key` + SHA-256 request hash on onboarding, operator provisioning, and all financial ledger/invoice mutations (`422` missing, `409` conflict).
11. **Gateway Rate Limits & Body Bounds:** Stricter Gateway limits on mutating `/api/v1/platform/*` paths (`rl:gw:platform:{user_id}:{ip}`) + `GATEWAY_MAX_BODY_BYTES` (`413`).
12. **Zero Plaintext Secrets:** `platform_settings`, `onboarding_workflows`, `platform_audit_logs`, and `outbox_events` block secret patterns (`422 SECRET_STORAGE_FORBIDDEN`); onboarding owner passwords are forwarded directly in-memory to `auth` and never persisted.
13. **Zero PHI Exposure & Clinical Route Barrier:** `platform` stores zero PHI; platform operators lack tenant-context clinical access unless separately granted a hospital membership and tenant-scoped clinical role (which cannot run through `/api/v1/platform/*`).
14. **Sanitized Error Responses:** `SQLAlchemyError` -> `503 DATABASE_ERROR`; unhandled `Exception` -> `500 INTERNAL_SERVER_ERROR` with correlation ID only.
15. **SSRF Prevention:** Service URLs strictly validated at startup from config (`http://` / `https://`); no user-controlled URLs fetched synchronously.
16. **Synchronous Audit Atomicity:** `platform_audit_logs` write failure rolls back the enclosing transaction (`503 AUDIT_PERSISTENCE_FAILED`).

---

## 6. External APIs, Internal APIs & RabbitMQ Contracts

### 6.1 Public Platform Control-Plane Endpoints (`/api/v1/platform/*`)
All routes require Gateway Auth JWT + `"mfa" in actor.amr` + NO `X-Tenant-Context` + PDP approval (`[F]` = requires fresh `mfa_verified_at <= AUTH_MFA_FRESHNESS_SECONDS`; `[I]` = requires `Idempotency-Key`):

| Domain | Endpoints | Permission Code | Guards |
|---|---|---|---|
| **Operators** | `GET /operators`, `POST /operators`, `PATCH /operators/{id}/status` | `platform:operator:read` / `:manage` | `POST` `[F][I]`, `PATCH` `[F]`; self-mod `403`; last super admin `409` |
| **Settings** | `GET /settings`, `PUT /settings/{key}` | `platform:config:read` / `:manage` | `PUT` `[F]` on security/quota keys; optimistic `version`; secret check `422` |
| **Onboarding** | `POST /hospitals/onboard`, `GET /onboarding-workflows`, `GET /onboarding-workflows/{id}`, `POST /onboarding-workflows/{id}/resume`, `POST /onboarding-workflows/{id}/abort` | `platform:hospital:provision` / `:read` | `POST /onboard` `[F][I]` (Step-0 commit); `/resume` & `/abort` `[F]` |
| **Hospitals & Lifecycle** | `GET /hospitals`, `GET /hospitals/{tenant_id}`, `PATCH /hospitals/{tenant_id}/lifecycle`, `POST /hospitals/{tenant_id}/trial/extend` | `platform:hospital:read` / `:lifecycle` | `archived` requires `[F]` + `confirmation_code == hospital.code` |
| **Plans & Subscriptions** | `GET/POST/PATCH /plans*`, `GET /hospitals/{id}/subscription`, `POST /hospitals/{id}/subscription/change-plan` | `platform:subscription:read` / `:manage` | `change-plan` `[F][I]`; downgrade usage check `409` |
| **Invoices & Admin Ledger** | `GET /hospitals/{id}/invoices`, `POST /hospitals/{id}/invoices`, `POST /invoices/{id}/payments`, `POST /invoices/{id}/credits`, `POST /invoices/{id}/refunds`, `POST /invoices/{id}/void` | `platform:subscription:read` / `:manage` | All writes `[F][I]`; `admin_manual` settlement only; row-locked `FOR UPDATE` |
| **Flags & Entitlements** | `GET/POST/PATCH /feature-flags*`, `PUT /hospitals/{id}/entitlements/{flag_key}` | `platform:entitlement:read` / `:manage` | `kill_switch_active` `[F]`; version-fenced `plat:ever` / `plat:killswitch` |
| **Quotas & Usage** | `GET /hospitals/{id}/usage`, `PATCH /hospitals/{id}/quotas`, `POST /hospitals/{id}/usage/reconcile` | `platform:quota:read` / `:manage` | `PATCH /quotas` `[F]`; syncs `tenant` `/limits` |
| **Analytics, Audit & DLQ** | `GET /analytics/overview`, `GET /audit-logs`, `POST /dlq/replay` | `platform:analytics:read`, `:audit:read`, `:config:manage` | `POST /dlq/replay` `[F]`; allowlisted `platform.*` queues only |

### 6.2 Internal Service-Only Endpoints (`/internal/v1/platform/*`)
Blocked at Gateway (`404`); gated by verified `X-Service-Authorization` (`aud="platform"`):
- `GET /internal/v1/platform/tenants/{tenant_id}/entitlements` — Versioned commercial entitlements & limits for downstream service `require_entitlement` checks (`allowed` trusted services only).
- `GET /internal/v1/platform/settings/{key}` — Non-secret global operational config lookup.
- `POST /internal/v1/platform/usage/report` — Bounded idempotent consumption metric updates from domain services (`Idempotency-Key` required).
- `POST /internal/v1/platform/dlq/replay` — Restricted to `caller.service_name in ("platform", "authorization")`.

### 6.3 RabbitMQ Event Contracts, Versioning & Ordering (`uhms.events`)
- **Naming & Compatibility:** `<domain>.<entity>.<action>.v<major>`. Backward-compatible additions increment payload attributes within `v1`; breaking contract changes bump `.v2`.
- **Published (`platform.outbox_events`):** `platform.operator.provisioned.v1`, `platform.operator.status_changed.v1`, `platform.setting.updated.v1`, `platform.hospital.onboarded.v1`, `platform.onboarding.aborted.v1`, `platform.hospital.lifecycle_governed.v1`, `platform.subscription.created.v1`, `platform.subscription.updated.v1`, `platform.subscription.limits_updated.v1`, `platform.invoice.settled.v1`, `platform.entitlements.updated.v1`, `platform.quota.threshold_crossed.v1`.
- **Consumed (`platform.domain_events` queue, `manual ack`, `platform.processed_events` idempotency, `RETRY_BACKOFF_SECONDS=(5,30,120)`, `.dlq` + `.quarantine` via `dlq_replay_states`):**
  - `auth.user.status_changed.v1`
  - `tenant.hospital.registered.v1`, `tenant.hospital.lifecycle_changed.v1` (enforces monotonic `source_lifecycle_version > current`), `tenant.hospital.settings_updated.v1`
  - `tenant.branch.created.v1`, `tenant.branch.updated.v1`, `tenant.membership.granted.v1`, `tenant.membership.updated.v1`, `tenant.membership.revoked.v1` (reconciled periodically via `GET /internal/v1/tenant/hospitals/{id}/usage` against drift)
  - `authorization.rollout.updated.v1` (updates `hospital_directory.authz_enforcement_mode` monotonically)

---

## 7. API Gateway Integration Requirements

1. **`backend/gateway/config.py`:** Add `PLATFORM_SERVICE_URL: str = Field(default="http://platform-service:8000")` and include `"platform"` in `GET /api/v1/gateway/info`.
2. **`backend/gateway/routes.py`:**
   - Route `platform/` to `settings.PLATFORM_SERVICE_URL`.
   - Enforce platform-control security on `platform/*` and `authorization/platform*`: reject `X-Tenant-Context` (`403 TENANT_CONTEXT_NOT_ALLOWED`), validate Auth JWT + Redis session revocation, verify `"mfa" in actor.amr` (`403 MFA_REQUIRED`), apply stricter mutation rate limiting, mint `X-Service-Authorization` (`aud="platform"`) + `X-Actor-Assertion` (`aud="platform"`, including `mfa_verified_at`), strip `RESERVED_INTERNAL_HEADERS`, and block `/internal/v1/platform/*` (`404`).

---

## 8. Testing Strategy & Acceptance Criteria (`20` Mandatory Scenarios)

### 8.1 Explicit Negative Security & Resilience Test Requirements
Implementation tests in `module/platform` MUST include dedicated negative/fault-injection suites for:
1. **Forged internal-service context:** Executing `SET LOCAL app.internal_service = 'true'` on `svc_platform_runtime`, plus calling `/internal/v1/platform/*` without valid signed `X-Service-Authorization` or with wrong audience.
2. **Missing signed service assertions:** Direct call to `/api/v1/platform/*` bypassing Gateway (`X-Service-Authorization` missing or signed by non-`gateway` service) or missing `X-Actor-Assertion`.
3. **Cross-tenant access:** Pooled SQL session with non-null `app.current_tenant_id` querying `platform` tables (`0` rows), plus HTTP calls carrying `X-Tenant-Context` to `/api/v1/platform/*` (`403`).
4. **Platform operator accessing clinical/tenant data:** Platform operator attempting tenant/clinical endpoints without hospital membership & `X-Tenant-Context` (`403`), and `svc_platform_runtime` attempting cross-schema queries against `auth`/`tenant`/`authorization` (`ProgrammingError`).
5. **Stale entitlement cache:** Disabling feature or activating `kill_switch_active=True` while downstream/client uses pre-mutation cache (`plat:ever` / `plat:killswitch` immediately blocks access; Authorization `ALLOW` does NOT bypass disabled entitlement).
6. **Duplicate financial transactions:** Concurrent/replayed `POST /invoices/{id}/payments` with identical/conflicting `Idempotency-Key`, overpayment `> total_minor`, and `svc_platform_runtime`/`svc_platform_internal` attempting `UPDATE`/`DELETE` on `subscription_ledger_entries`.
7. **Last-super-admin removal:** Suspending/deactivating or revoking `super_admin` when only 1 active `super_admin` remains (`409 LAST_SUPER_ADMIN_PROTECTED`).
8. **Audit write failure:** Simulated failure inserting `platform_audit_logs` aborts mutation cleanly (`503 AUDIT_PERSISTENCE_FAILED`).
9. **Partial onboarding failure & recovery:** Crash after Step 0/Step 1/Step 2 followed by `/resume` (zero duplicates via `onboard:{wf_id}:*` sub-keys) and `/abort` tenant cleanup.
10. **MFA step-up replay, tampering & refresh bypass:** Same-step TOTP replay, consumed challenge reuse, forged `X-AMR` / `mfa_verified_at`, future timestamp manipulation, and `/auth/refresh` non-extension of `mfa_verified_at`.

### 8.2 Acceptance Criteria Table

| # | Scenario | Preconditions | Action | Expected Result | Failure Behavior |
|---|---|---|---|---|---|
| **1** | **MFA & Freshness Enforcement** | User with `amr=["pwd"]`, OR `amr=["pwd","mfa"]` with `mfa_verified_at` older than `AUTH_MFA_FRESHNESS_SECONDS` | Call `GET /hospitals` (no MFA) or `POST /operators` (stale MFA) via Gateway | No MFA -> `403 MFA_REQUIRED`; stale MFA -> `403 MFA_STEP_UP_REQUIRED` | Never executes platform mutation |
| **2** | **Cross-Tenant Context & Access Blocked** | User holds valid `X-Tenant-Context`, OR runtime SQL sets `app.current_tenant_id=<uuid>` | Call `/api/v1/platform/hospitals` with `X-Tenant-Context`; query `platform` tables with non-null `current_tenant_id` | HTTP -> `403 TENANT_CONTEXT_NOT_ALLOWED`; RLS returns `0` rows across Cat A & Cat B tables | Fails closed on leaked context |
| **3** | **Missing Signed Service Assertions** | Direct HTTP request to `platform-service` omitting `X-Service-Authorization`, using wrong `aud`, or non-Gateway `X-Actor-Assertion` | Call `/api/v1/platform/operators` or `/internal/v1/platform/settings/x` directly | `401`/`403 PLATFORM_GATEWAY_REQUIRED` / `CALLER_SERVICE_UNTRUSTED` | Strips/ignores client `X-*` headers |
| **4** | **Forged `app.internal_service` Blocked** | `svc_platform_runtime` SQL connection open | Run `SELECT set_config('app.internal_service','true',true); SELECT * FROM platform.processed_events / platform_operators;` | `processed_events` raises `ProgrammingError`; `platform_operators` obeys runtime policy only (`0` rows without user context) | Runtime role cannot self-elevate |
| **5** | **Platform Operator Denied Clinical Data** | Valid `platform_super_admin` (`tenant_id=None`, `mfa` verified), NO hospital membership | Attempt `GET /api/v1/tenant/current` or future clinical endpoint, or cross-schema SQL `SELECT * FROM tenant.hospitals` | Gateway rejects missing `X-Tenant-Context` (`403`); PDP denies; PG raises cross-schema `ProgrammingError` | Zero clinical or tenant data exposed |
| **6** | **Non-Super-Admin Denied by PDP** | User with `amr=["pwd","mfa"]`, no tenant context, lacks `platform:*` role | Call `POST /api/v1/platform/hospitals/onboard` | `authorization` PDP denies -> `403 PERMISSION_DENIED` | Fails closed `503` if PDP/Redis down |
| **7** | **Last Super Admin & Self-Suspension Guard** | Sole active `super_admin` `A` exists alongside `B` (`platform_ops`) | `A` tries suspending `A`; then `A` (or internal admin call) tries deactivating `A` (sole active `super_admin`) | Self-action -> `403 SELF_MODIFICATION_FORBIDDEN`; last super admin -> `409 LAST_SUPER_ADMIN_PROTECTED` | Both DB & Authz roles unchanged |
| **8** | **Operator Cross-Service Revocation** | Active operator `O` holds `platform_ops` role + valid Auth session | Super Admin suspends `O` via `PATCH /operators/{O}/status` | `platform_operators.status='suspended'`, Authz platform role revoked (`authz:uver="revoked"`), Auth sessions revoked (`revoked:sid`) | Subsequent request by `O` fails immediately (`401`/`403`) |
| **9** | **Global Config Secrets & Concurrency** | Setting at `version=1` | Submit `value` containing `-----BEGIN PRIVATE KEY-----` or key `api_secret`; then stale `version=0` write | Secret -> `422 SECRET_STORAGE_FORBIDDEN`; stale version -> `409 CONFLICT` | `platform_setting_history` append-only |
| **10** | **Step-0 Onboarding Idempotency & Secrets** | Super Admin + `Idempotency-Key=K1` | `POST /onboard`, replay `K1` identically, replay `K1` with altered `code` | First -> `201`; replay -> identical snapshot, `0` duplicates; altered -> `409 IDEMPOTENCY_KEY_CONFLICT`; password never stored | Step 0 committed before Auth call |
| **11** | **Partial Onboarding Crash Recovery & Abort** | Simulated failure at Step 2 (`tenant` `503`) after Step 1 creates `auth_user_id`; second workflow aborted | Call `POST .../resume` after recovery; call `POST .../abort` on second workflow | `/resume` completes using `onboard:{wf_id}:*` with `0` duplicate Auth/Tenant rows; `/abort` transitions created tenant to `archived` | No orphaned active hospitals |
| **12** | **Duplicate Financial Tx & Ledger Immutability** | Open invoice (`total_minor=10000` INR); `settlement_source='admin_manual'` | Replay `POST /payments` (`amount=6000`, `Idempotency-Key=P1`), attempt `amount=5000` (overpay), attempt `UPDATE`/`DELETE` ledger | Replay P1 -> single ledger entry (`amount_paid=6000`); overpay -> `422 OVERPAYMENT_NOT_ALLOWED`; `UPDATE`/`DELETE` -> DB error (`ProgrammingError` / trigger exception) | Currency mismatch rejected `422` |
| **13** | **Refund, Void & Subscription Integrity** | Paid invoice (`10000`) and open invoice (`5000`) | Record `refund_adjustment` (`10000`) referencing payment entry; `void` open invoice; attempt `void` on paid invoice | Paid -> `refunded`; open -> `void`; void-after-payment -> `409 CONFLICT`; net revenue analytics decremented accurately | Never creates unlinked negative ledger rows |
| **14** | **Entitlement Precedence & Stale Cache** | User holds RBAC `ALLOW` for `pharmacy:dispensation:create`; plan enables `module.pharmacy.enabled`; later `kill_switch_active=True` | Downstream service checks `require_entitlement("module.pharmacy.enabled")` before and immediately after kill switch | Before -> `200`; immediately after kill switch -> `403 FEATURE_KILL_SWITCH_ACTIVE` (`plat:ever`/`plat:killswitch` invalidates stale cache) | RBAC `ALLOW` never bypasses entitlement |
| **15** | **Entitlement Service / Redis Outage** | Redis stopped OR `platform-service` unreachable without valid versioned cache | Downstream service executes `require_entitlement(...)` | `503 ENTITLEMENT_DEPENDENCY_UNAVAILABLE` | Never fails open to `enabled=True` |
| **16** | **Downgrade Quota Guard & Lifecycle Sync** | Active hospital `H` has 4 branches (`max_branches=10`) | Immediate downgrade to `max_branches=2`; later suspend `H` via `/lifecycle` | Immediate downgrade -> `409 QUOTA_EXCEEDED`; suspend -> `tenant` sets `tctx:tenant_gate="revoked"` & invalidates `plat:ever:{H}` | Existing Tenant context rejected `403` |
| **17** | **Audit Write Failure Rollback** | Fault injected on `platform_audit_logs` `INSERT` | Execute `PUT /settings/{key}` or `PATCH /quotas` | Transaction rolls back -> `503 AUDIT_PERSISTENCE_FAILED`; domain table untouched | Zero unaudited mutations |
| **18** | **Event Ordering, Consumer Idempotency & DLQ Cap** | Workers running (`enable_workers=True`); stale `lifecycle_version=1` event arrives after `version=2`; poisoned DLQ message | Deliver duplicate & out-of-order events; replay poisoned DLQ `> MAX_DLQ_REPLAY_COUNT` | Stale event ignored cleanly; duplicate deduplicated (`processed_events`); poisoned message quarantined via `dlq_replay_states` | Matches `authorization` DLQ safety |
| **19** | **TOTP Step-Up Enrollment, Replay & Tampering** | Active user in `auth` with `TOTP` factor; Gateway & Auth running | Replay valid TOTP within same 30s step, reuse consumed `challenge_id`, inject forged `X-AMR` / `mfa_verified_at` header | Same-step TOTP replay rejected (`401`); reused challenge rejected (`401`); forged headers stripped | Secret never plaintext in DB/logs |
| **20** | **Refresh Bypass & MFA Freshness Expiry** | Operator completed MFA at `t = T0`; later at `t = T0 + 20m` (`> AUTH_MFA_FRESHNESS_SECONDS=900`) refreshes access token via `/auth/refresh` | Call high-risk `PATCH /platform/hospitals/{id}/lifecycle` (`archived`) or `POST /platform/operators` using newly refreshed Access JWT | `/refresh` preserves original `mfa_verified_at = T0`; `platform` rejects `403 MFA_STEP_UP_REQUIRED` until fresh `/auth/mfa/verify` completes | Refresh NEVER resets `mfa_verified_at` |

---

## 9. Exact Cross-Service Dependency & Implementation Plan (5 Ordered Stages)

Implement cleanly inside `module/platform` (created from `origin/dev`) in this exact strict order, keeping changes minimal and preserving backward compatibility for all existing tests:

### Stage 1 — Auth MFA Step-Up & Shared Context Propagation
- **Depends On Already Implemented Services:** Phase 0 shared crypto/outbox (`common/security.py`, `common/outbox.py`), `auth` `0001_initial_auth_schema`, `redis` (`revoked:sid:*`), `rabbitmq` (`uhms.events`).
- **Affected Files:**
  - `backend/shared/context.py` (`ActorContext.mfa_verified_at: int | None = None`)
  - `backend/common/security.py` (`validate_user_access_token`, `mint_actor_assertion`, `verify_actor_assertion`, TOTP/AEAD helpers)
  - `backend/services/auth/config.py` (`AUTH_MFA_ENCRYPTION_KEY`, `AUTH_MFA_ENCRYPTION_KID`, `AUTH_MFA_CHALLENGE_TTL_SECONDS`, `AUTH_MFA_FRESHNESS_SECONDS`)
  - `backend/services/auth/models.py` (`UserMfaFactor`, `MfaRecoveryCode`, `MfaChallenge`, `Session.amr`, `Session.mfa_verified_at`)
  - `backend/services/auth/migrations/versions/0002_auth_mfa_and_session_assurance.py` (additive columns + 3 MFA tables; non-breaking server defaults)
  - `backend/services/auth/schemas.py`, `service.py`, `routes.py` (`/api/v1/auth/mfa/*`, `GET /internal/v1/auth/users/lookup`, `PATCH /internal/v1/auth/users/{id}/status`)
- **Tests & Compatibility Risks:** Existing password-login tests remain compatible (`amr=["pwd"]`, `mfa_verified_at=None`); risk of breaking existing JWT fixtures mitigated by keeping `mfa_verified_at` optional on non-MFA routes while mandatory on `/api/v1/platform/*`. Run full `auth` suite + MFA enrollment/replay/tamper/refresh-non-extension/lookup/status revocation tests.

### Stage 2 — Authorization Service Trust, Permissions & Operator Role Sync
- **Depends On Already Implemented Services:** Stage 1 (`mfa_verified_at` in `ActorContext`), `authorization` `0005_authz_dlq_replay_ledger`, `tenant` (`/internal/v1/tenant/scope/verify`).
- **Affected Files:**
  - `backend/services/authorization/service.py` (`SERVICE_TRUST_REGISTRY["platform"]`, `last_super_admin` check, internal operator role assignment/revocation methods)
  - `backend/services/authorization/seed.py` (expanded `platform:*` permissions & `platform_ops`/`platform_billing_admin`/`platform_support_readonly` templates)
  - `backend/services/authorization/routes.py` (`internal_get_tenant_rollout` allowlist + `POST/DELETE /internal/v1/authorization/platform/assignments`)
  - `backend/services/authorization/database.py` (optional freshness check helper in `require_platform_operator`)
  - `backend/services/authorization/migrations/` — Idempotent startup/CLI seed sync avoids schema migration churn unless enum/constraint changes require `0006`.
- **Tests & Compatibility Risks:** Risk of altering existing `hospital_owner` allowlists or `authorization` 94 tests mitigated by strictly scoping additions to `"platform"` namespace & platform roles. Run all existing `authorization` tests + `svc-platform` trust registry & role revocation tests.

### Stage 3 — Tenant Quota/Limits Sync & Usage Read APIs
- **Depends On Already Implemented Services:** `tenant` `0005_tenant_rollout_version`, `svc_tenant_internal` role, `authorization` rollout sync.
- **Affected Files:**
  - `backend/services/tenant/schemas.py`, `service.py`, `routes.py` (`PATCH /internal/v1/tenant/hospitals/{tenant_id}/limits`, `GET /internal/v1/tenant/hospitals/{tenant_id}/usage`, consumer handler for `platform.subscription.limits_updated.v1`)
  - `backend/services/tenant/migrations/` — **Zero schema changes required** (`max_branches`, `max_users`, `subscription_tier`, `license_expires_at` already exist on `tenant.hospitals`).
- **Tests & Compatibility Risks:** Risk of race between tenant onboarding/branch creation and `/limits` update mitigated with `SELECT ... FOR UPDATE` on `tenant.hospitals`. Run existing `tenant` tests + quota downgrade conflict (`409 QUOTA_EXCEEDED`) & usage count tests.

### Stage 4 — API Gateway & Shared Entitlement PEP
- **Depends On Already Implemented Services:** Stages 1–3 (`auth` MFA routes + `mfa_verified_at`, `authorization` platform permissions, `tenant` context verify).
- **Affected Files:**
  - `backend/gateway/config.py` (`PLATFORM_SERVICE_URL`)
  - `backend/gateway/routes.py` (`_resolve_upstream` for `platform/`, `_AUTHENTICATED_GLOBAL_PATHS` adding `auth/mfa/*`, platform-control protection rejecting `X-Tenant-Context` & enforcing `"mfa" in actor.amr`, forwarding `mfa_verified_at` & stricter rate limits)
  - `backend/common/entitlements.py` (`EntitlementClient`, `require_entitlement` with version-fenced Redis + fail-closed `503`)
- **Tests & Compatibility Risks:** Risk of breaking `auth/tenant/authorization` routing or existing optional-tenant paths mitigated by preserving `_PUBLIC_ALLOWLIST` and isolating `platform/*` rules. Run existing Gateway suite + MFA/tenant-exclusion/404-internal tests.

### Stage 5 — Platform Service Implementation, Docker & Live E2E
- **Depends On Already Implemented Services:** Stages 1–4 (`auth`, `authorization`, `tenant`, `gateway`), shared PostgreSQL, Redis, RabbitMQ.
- **Affected Files:**
  - `backend/services/platform/` (`alembic.ini`, `migrations/0001_initial_platform_schema.py` creating `svc_platform_runtime`, `svc_platform_internal`, 18 tables, `FORCE ROW LEVEL SECURITY`, append-only triggers; `config.py`, `database.py`, `models.py`, `schemas.py`, `service.py`, `routes.py`, `main.py` with workers)
  - `docker-compose.yml` (`platform-migrate`, `platform-service` on port `8004`, `SERVICE_PUBLIC_KEYS_JSON` updated with `svc-platform-v1`, Auth `AUTH_MFA_ENCRYPTION_KEY`)
  - `.env.example`, `docs/architecture/database-schemas.md` (registering `platform` 18 tables at implementation time)
  - `tests/` (unit, dual-role PG RLS negative tests, financial/ledger concurrency, Step-0 onboarding crash/resume/abort, MFA freshness bypass tests, entitlement precedence & fail-closed, worker/DLQ, live Docker E2E)
- **Tests & Compatibility Risks:** Risk of impacting shared Redis/RabbitMQ or existing container startup mitigated via strict `plat:*` key prefixing, isolated `platform.*` queues, and full cross-service regression run across `base`, `auth`, `tenant`, `authorization`, `gateway`, and `platform`.

