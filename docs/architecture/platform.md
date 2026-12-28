# Platform Management (`platform`) Architecture

**Module:** Module 4 — Platform Management (`platform`)  
**Service Location:** `backend/services/platform/` (planned on `module/platform`)  
**Owned PostgreSQL Schema:** `platform`  
**Database Roles:** `svc_platform_runtime` (Gateway-forwarded Platform Operator API pool) & `svc_platform_internal` (internal APIs & background workers), both `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`, non-owner  
**Approved Specification:** [PRD-04-Platform-Management.md](file:///c:/Users/yanku/Documents/UHMS/docs/prd/PRD-04-Platform-Management.md) (v1.2)  
**Baseline Alignment:** `origin/dev` @ `c0ac7dfa961828e6aa33eb0c64a094e08cd56ae8`

---

## 1. Service Boundaries & Ownership Model

The `platform` microservice is the **Super Admin Control Plane** for UHMS. It coordinates tenant provisioning, SaaS subscription/administrative ledger management (with **no payment-gateway processing**), global non-secret configuration, commercial feature entitlements, usage quotas, and cross-tenant analytics without duplicating identity (`auth`), organizational hierarchy (`tenant`), or RBAC/ABAC policy evaluation (`authorization`), and without ever storing or accessing Protected Health Information (PHI).

```mermaid
flowchart TB
    subgraph Edge["Edge & Security Layer"]
        UI["Platform Admin UI"] -->|"Auth JWT (amr includes 'mfa' + mfa_verified_at)\nX-Tenant-Context Forbidden"| GW["API Gateway (:8080)"]
    end

    subgraph ControlPlane["Platform Management (:8004, schema: platform)"]
        API["Public Router (/api/v1/platform/*)\nPool: svc_platform_runtime (allow_internal_service=False)"]
        INT["Internal Router (/internal/v1/platform/*)\nGated by EdDSA X-Service-Authorization + caller allowlist"]
        WRK["Async Workers\n(Outbox Relay + Event Consumer + Rollups)"]
        PG[("PostgreSQL: platform schema\n18 Tables + ENABLE & FORCE RLS")]
        RED[("Shared Redis\nplat:* namespace only")]
        API --> PG
        INT --> PG
        WRK --> PG
        API <--> RED
        INT <--> RED
    end

    subgraph CoreServices["Existing & Future UHMS Microservices"]
        AUTH["Auth (:8001, auth)"]
        TEN["Tenant (:8002, tenant)"]
        AUTHZ["Authorization (:8003, authorization)"]
        DOM["Future Clinical/Billing Services\n(require_permission + require_entitlement)"]
        RMQ[("RabbitMQ\nuhms.events / uhms.events.dlx")]
    end

    GW -->|"X-Service-Authorization +\nX-Actor-Assertion (aud=platform, mfa_verified_at)"| API
    API -->|"require_permission('platform:*')"| AUTHZ
    API -->|"User Provision / Lookup / Status"| AUTH
    API -->|"Onboard / Lifecycle / Limits / Usage"| TEN
    API -->|"Bootstrap Owner / Platform Role Sync / Perms"| AUTHZ
    DOM -->|"plat:ever + /internal/v1/platform/tenants/{id}/entitlements"| INT
    WRK <--> RMQ
    AUTH -.->|"auth.user.status_changed.v1"| RMQ
    TEN -.->|"tenant.hospital.* / branch.* / membership.*"| RMQ
    AUTHZ -.->|"authorization.rollout.updated.v1"| RMQ
```

### Cross-Service Prerequisite Extensions (Verified Against `origin/dev`)
During `module/platform` implementation, the following verified prerequisites must be implemented alongside `platform` ([PRD-04 §1.2](file:///c:/Users/yanku/Documents/UHMS/docs/prd/PRD-04-Platform-Management.md#L27)):
1. **`gateway`:** Add `PLATFORM_SERVICE_URL` (`http://platform-service:8000`, port `8004`), route `/api/v1/platform/*`, reject `X-Tenant-Context` (`403 TENANT_CONTEXT_NOT_ALLOWED`), enforce `"mfa" in actor.amr` (`403 MFA_REQUIRED`), propagate `mfa_verified_at`, apply stricter mutation rate limits, and block `/internal/v1/platform/*` (`404`).
2. **`authorization`:** Register `"platform"` in `SERVICE_TRUST_REGISTRY` & `SERVICE_PUBLIC_KEYS_JSON` (`svc-platform-*`), allow `"platform"` on `GET /internal/v1/authorization/tenants/{id}/rollout`, add `POST/DELETE /internal/v1/authorization/platform/assignments` for operator lifecycle sync, and sync expanded `platform:*` permissions & operator role templates.
3. **`auth` & Shared Contracts (Mandatory Stage-1 Prerequisite):** Implement full TOTP MFA enrollment, AES-256-GCM encrypted secret storage (`AUTH_MFA_ENCRYPTION_KEY`), replay-protected single-use challenges (`/api/v1/auth/mfa/*`), non-refreshable `auth.sessions.mfa_verified_at` & `amr`, internal `GET /internal/v1/auth/users/lookup` & `PATCH /internal/v1/auth/users/{user_id}/status`, propagate `mfa_verified_at` through Access JWT -> `ActorContext` -> `X-Actor-Assertion`, and add `backend/common/entitlements.py` (`EntitlementClient`, `require_entitlement`).
4. **`tenant`:** Add `PATCH /internal/v1/tenant/hospitals/{tenant_id}/limits`, `GET /internal/v1/tenant/hospitals/{tenant_id}/usage`, and `platform.subscription.limits_updated.v1` consumption.

---

## 2. Step-0 Crash-Safe Hospital Onboarding Sequence

Before calling any external service, `platform` **commits Step 0** (`onboarding_workflows.status='initiated'`, `id=wf_id`) to PostgreSQL so every downstream call (`auth`, `tenant`, `authorization`) uses a deterministic sub-idempotency key bound to `wf_id`. Plaintext bootstrap passwords are forwarded strictly in-memory and never written to workflow checkpoints, audit logs, or outbox payloads.

```mermaid
sequenceDiagram
    autonumber
    actor SA as Super Admin (Fresh MFA)
    participant GW as API Gateway
    participant Plat as Platform Service
    participant Authz as Authorization (PDP)
    participant Auth as Auth Service
    participant Ten as Tenant Service

    SA->>GW: POST /api/v1/platform/hospitals/onboard (Idempotency-Key)
    GW->>GW: Verify Auth JWT + 'mfa' in amr + reject X-Tenant-Context
    GW->>Plat: Forward + X-Service-Authorization + X-Actor-Assertion (with mfa_verified_at)
    Plat->>Plat: Enforce fresh MFA (<= AUTH_MFA_FRESHNESS_SECONDS)
    Plat->>Authz: POST /internal/v1/authorization/evaluate (platform:hospital:provision)
    Authz-->>Plat: 200 ALLOW
    Plat->>Plat: Step 0: Commit onboarding_workflows (wf_id, idempotency_key, request_hash)
    Plat->>Auth: POST /internal/v1/auth/users (Idempotency-Key: onboard:{wf_id}:auth)
    Auth-->>Plat: 201 UserPublic (auth_user_id)
    Plat->>Plat: Checkpoint step='auth_provisioned'
    Plat->>Ten: POST /internal/v1/tenant/hospitals (Idempotency-Key: onboard:{wf_id}:tenant)
    Ten-->>Plat: 201 Hospital + Primary Branch + Bootstrap Membership
    Plat->>Plat: Checkpoint step='tenant_provisioned'
    Plat->>Authz: POST /internal/v1/authorization/bootstrap-owner (tenant_id, user_id)
    Plat->>Plat: Commit hospital_subscriptions + hospital_directory + usage_counters + audit + outbox
    Plat-->>SA: 201 OnboardingWorkflowResult
```

If any step fails transiently (`failed_retryable`), `POST /api/v1/platform/onboarding-workflows/{wf_id}/resume` resumes cleanly using the saved `wf_id` and deterministic `onboard:{wf_id}:*` sub-keys; `POST .../abort` transitions any created hospital to `archived` and marks the workflow `aborted_compensated`.

---

## 3. Database Schema (`platform`), Service Identity & Exact RLS Design

All **18 non-Alembic tables** run with `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` (`REVOKE ALL FROM PUBLIC`).

### Key Security Boundary: RLS Defense-in-Depth vs. PDP Authorization & Signed Service Assertions
- **`app.internal_service = 'true'` does NOT authenticate callers.** Only cryptographic EdDSA verification of `X-Service-Authorization` (`verify_service_token` + `ServiceKeyBinding` + route caller allowlist) authenticates service-to-service requests before `get_internal_db_session` opens a `svc_platform_internal` transaction.
- **RLS is NOT identity or Super-Admin authorization:** Operators use `tenant_id = NULL` so their control-plane session never crosses into hospital tenant-scoped routes. `platform` verifies Gateway `X-Actor-Assertion`, `"mfa" in actor.amr` + `mfa_verified_at` freshness, and `authorization` PDP (`require_permission("platform:...")`) **before** any SQL executes; RLS acts as a database-level fail-closed containment boundary blocking `PUBLIC`, missing user GUCs, forged `app.internal_service` GUCs on `svc_platform_runtime`, or pooled tenant-bound (`current_tenant_id != ''`) queries.
- `svc_platform_runtime` (`allow_internal_service=False`) **never** reads `app.internal_service`; `set_config('app.internal_service', 'true', true)` on a runtime connection grants zero privilege escalation.

### 3-Category Table & RLS Separation
1. **Category A — Global Platform Tables (`platform_operators`, `platform_settings`, `platform_setting_history`, `subscription_plans`, `plan_entitlements`, `feature_flags`, `onboarding_workflows`):**
   - `svc_platform_runtime` `USING` / `WITH CHECK`: `NULLIF(current_setting('app.current_tenant_id', true), '') IS NULL AND NULLIF(current_setting('app.current_user_id', true), '') IS NOT NULL` (blocks pooled sessions carrying any `tenant_id` or missing user identity).
2. **Category B — Tenant-Attributed Control-Plane Tables (`hospital_directory`, `hospital_subscriptions`, `subscription_invoices`, `subscription_ledger_entries`, `tenant_feature_overrides`, `tenant_usage_counters`, `usage_daily_snapshots`, `platform_audit_logs`):**
   - Same strict `svc_platform_runtime` isolation (`current_tenant_id IS NULL AND current_user_id IS NOT NULL`), ensuring hospital-scoped sessions return `0` rows.
   - Immutable tables (`platform_setting_history`, `subscription_ledger_entries`, `platform_audit_logs`) allow `SELECT, INSERT` only and enforce a PostgreSQL `BEFORE UPDATE OR DELETE` trigger protecting all roles.
3. **Category C — Worker / Internal Infrastructure Tables (`outbox_events`, `processed_events`, `dlq_replay_states`):**
   - `outbox_events`: `svc_platform_runtime` holds `INSERT` only; internal worker uses `svc_platform_internal` (`current_setting('app.internal_service', true) = 'true'`).
   - `processed_events` and `dlq_replay_states`: `REVOKE ALL` for `svc_platform_runtime` (default deny).

---

## 4. Administrative Ledger & Commercial Entitlement Enforcement

### Financial Invariants (No Payment Processing)
- Module 4 records **administrative settlements (`settlement_source='admin_manual'`)**, never card/gateway transactions.
- All monetary values are integer minor units (`BIGINT`) in a single currency per subscription/invoice; proration uses `Decimal` `ROUND_HALF_UP`.
- `subscription_invoices.idempotency_key` and `subscription_ledger_entries.idempotency_key` (`UNIQUE NOT NULL`) prevent duplicate charges, settlements, credits, or refunds under `SELECT ... FOR UPDATE` row locking (`hospital_subscriptions` -> `subscription_invoices`).

### Subscription State & Entitlement Precedence

```mermaid
stateDiagram-v2
    [*] --> trialing: Plan with trial_days > 0
    [*] --> active: Paid plan activated immediately
    trialing --> active: Plan activated / zero overdue balance
    trialing --> past_due: Trial ends without conversion
    active --> past_due: Renewal invoice unpaid at period end
    past_due --> active: Admin settlement clears overdue invoices
    past_due --> grace_period: Past-due threshold crossed
    grace_period --> active: Settled before grace_ends_at
    grace_period --> suspended: Grace expires -> syncs tenant 'suspended'
    suspended --> active: Settlement + reactivation -> syncs tenant 'active'
    active --> cancelled: Cancelled at period end
    suspended --> expired: Archive / non-renewal timeout
```

**Deterministic Entitlement Precedence & Fail-Closed Downstream Enforcement:**
1. Flag missing / inactive / `kill_switch_active = True` -> `False` (`KILL_SWITCH_ACTIVE`)
2. Hospital `lifecycle_status in ('suspended', 'archived')` -> `False` (`TENANT_INACTIVE`)
3. Active unexpired `tenant_feature_overrides` -> `override.enabled` (`TENANT_OVERRIDE`)
4. Active subscription's `plan_entitlements` -> `plan_entitlement.enabled` (`PLAN_ENTITLEMENT`)
5. Global `feature_flags.default_enabled` / deterministic `rollout_percentage` -> (`GLOBAL_ROLLOUT` / `GLOBAL_DEFAULT`)

**Authorization `ALLOW` never overrides a disabled commercial entitlement.** Downstream domain services enforce both `require_permission(...)` and `require_entitlement(...)` ([PRD-04 §3 FR-F](file:///c:/Users/yanku/Documents/UHMS/docs/prd/PRD-04-Platform-Management.md#L150)), verifying version-fenced Redis keys (`plat:ever:{tenant_id}`, `plat:killswitch:{flag_key}`, `plat:entitlements:{tenant_id}:v{ver}`, TTL clamped to override expiry) or calling `/internal/v1/platform/tenants/{id}/entitlements` — failing closed with `503 ENTITLEMENT_DEPENDENCY_UNAVAILABLE` if Redis or `platform` is unavailable without verified state.

---

## 5. Pre-Implementation Verification Checklist

Before merging `module/platform` into `dev`, execute the 5-stage build plan in [PRD-04 §9](file:///c:/Users/yanku/Documents/UHMS/docs/prd/PRD-04-Platform-Management.md#L392) (`Auth -> Authorization -> Tenant -> Gateway -> Platform`) and pass all **20 acceptance scenarios** in [PRD-04 §8.2](file:///c:/Users/yanku/Documents/UHMS/docs/prd/PRD-04-Platform-Management.md#L365-L388) — including MFA step-up replay/refresh-bypass checks and all mandatory negative security tests (`forged app.internal_service`, `missing signed assertions`, `cross-tenant access`, `platform operator clinical denial`, `stale entitlement cache`, `duplicate financial transactions`, `last-super-admin guard`, `audit write rollback`, and `partial onboarding crash/resume/abort`) — alongside `auth`, `tenant`, `authorization`, and `gateway` regression suites.
