# Database Schema Ownership & Migration Standards

## 1. Shared PostgreSQL, Schema-per-Service Convention

UHMS uses PostgreSQL with SQLAlchemy 2.0 (`asyncpg`) and Alembic. To enforce service boundaries from day one:

- Each microservice owns **exactly one PostgreSQL schema**.
- Each microservice maintains **its own `alembic.ini` and `migrations/` directory**.
- Each service stores its Alembic revision table **inside its own schema** (`version_table_schema = target_schema`), preventing migration collisions across services.
- `migrations/env.py` implements `include_object()` to ignore all tables outside the service's own schema.
- Cross-service database reads or writes are strictly prohibited. Services communicate via versioned HTTP APIs or RabbitMQ domain events.

## 2. Schema Ownership Registry

| Schema Name | Owning Service / Branch | Status in `base` | Notes |
|---|---|---|---|
| `base` | `base` | Created (`0001_initial_base_schema` -> `0002_base_runtime_role`) | Foundation verification & `base.alembic_version` only; zero business tables; runtime role `svc_base` (login + `USAGE` on the schema only) |
| `auth` | `auth` | Migrated (`0001_initial_auth_schema` -> `0002_auth_mfa`; head `0002_auth_mfa`) | Global authentication identity, sessions, TOTP MFA factors/challenges/recovery codes (`mfa_verified_at`), tokens; runtime role `svc_auth` |
| `tenant` | `tenant` | Migrated (`0001_initial_tenant_schema` -> `0005_tenant_rollout_version`; head `0005_tenant_rollout_version`) | Multi-hospital, branches, departments, facilities, memberships, context revocations, `hospitals.authz_enforcement_mode` & `authz_rollout_version`; `FORCE ROW LEVEL SECURITY` + separate `svc_tenant_runtime` & `svc_tenant_internal` roles |
| `authorization` | `authorization` | Migrated (`0001_initial_authorization` -> `0006_authz_platform_permissions`; head `0006_authz_platform_permissions`) | **17 non-Alembic owned tables**: RBAC + ABAC policies, SoD rules, break-glass overrides, PHI-free `decision_logs`, `policy_versions`, `subject_versions`, `tenant_rollout_states`, `outbox_events`, `processed_events`, and `dlq_replay_states` (crash-safe DLQ replay ledger); `FORCE ROW LEVEL SECURITY` + `svc_authz_runtime`, `svc_authz_platform`, & `svc_authz_internal` roles |
| `platform` | `platform` | Migrated (`0001_initial_platform_schema`; head `0001_initial_platform_schema`) | **18 non-Alembic owned tables**: Super Admin control plane (`platform_operators`, `platform_settings`, `platform_setting_history`, `subscription_plans`, `plan_entitlements`, `feature_flags`, `onboarding_workflows`, `hospital_directory`, `hospital_subscriptions`, `subscription_invoices`, `subscription_ledger_entries`, `tenant_feature_overrides`, `tenant_usage_counters`, `usage_daily_snapshots`, `platform_audit_logs`, `outbox_events`, `processed_events`, `dlq_replay_states`); `FORCE ROW LEVEL SECURITY`, append-only ledger triggers, & separate `svc_platform_runtime` / `svc_platform_internal` roles |
| `patient` | `patient` (future branch) | Reserved | Patient demographics & registry |
| `appointment` | `appointment` (future branch) | Reserved | Scheduling & visits |
| `billing` | `billing` (future branch) | Reserved | Invoices, claims, payments |
| `pharmacy` | `pharmacy` (future branch) | Reserved | Medications & dispensing |
| `notification` | `notification` (future branch) | Reserved | Email/SMS/push delivery logs |
| `ai` | `ai` (future branch) | Reserved | Clinical/operational AI workflows |

## 3. Connection Pooling & Transaction Management

- `common.database.DatabaseManager` configures connection pooling via `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_POOL_TIMEOUT`, `DB_POOL_RECYCLE`, and `pool_pre_ping=True`.
- `asyncpg` connections set `search_path="<service_schema>",public` (identifier-quoted so reserved keywords such as `"authorization"` parse safely).
- Request handlers obtain an `AsyncSession` via `get_db_session`, which commits automatically on success and rolls back on exception.
- Services with an *internal* role use a second, separately sized pool (`INTERNAL_DB_POOL_SIZE`, `INTERNAL_DB_MAX_OVERFLOW`). Pool saturation is exported as `uhms_db_pool_connections` ([observability.md](../operations/observability.md)). Transaction-local tenant context (section 6) is what makes pooled connections safe to reuse.

## 4. Production Schema Change Policy

- Never modify production schemas manually with ad-hoc DDL.
- Every schema change must be captured in a peer-reviewed Alembic migration (`alembic upgrade head`).

## 5. Database Roles and Least Privilege

| Kind | Roles | Used by | Notes |
|---|---|---|---|
| Administrator | `POSTGRES_USER` (bootstrap superuser) | `*-migrate` one-shot jobs and the infrastructure container only | Creates the service roles and runs Alembic. **Never** given to a serving container, including `base-service`. |
| Runtime | `svc_base`, `svc_auth`, `svc_tenant_runtime`, `svc_authz_runtime`, `svc_authz_platform`, `svc_platform_runtime` | `*-service` request handling | `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`, not table owners, privileges only on their own schema |
| Internal | `svc_tenant_internal`, `svc_authz_internal`, `svc_platform_internal` | workers (outbox relay, consumers), internal endpoints | separate pool and credential, narrower or different RLS policies than the runtime role |

Role passwords are created by each service's migration from settings (production: Docker secrets), must be distinct, and
production rejects weak or placeholder values. The `base` runtime role was added by migration `0002_base_runtime_role`
(earlier migrations are never edited). `svc_base` owns nothing and runs no queries beyond the health check, so it receives
only `USAGE` on schema `base`; access to `public`, other schemas and `base.alembic_version` is revoked.

## 6. Row-Level Security and Tenant Context

- Tenant-scoped tables in `tenant`, `authorization` and `platform` use `ENABLE` + `FORCE ROW LEVEL SECURITY`, so even the
  table owner is subject to the policies.
- Policies compare `tenant_id` (and `branch_id` where applicable) with transaction-local settings
  `app.current_tenant_id` / `app.current_user_id`, written by `DatabaseManager.session(...)` using
  `set_config(..., is_local => true)` inside an explicit transaction. The values vanish at commit/rollback, so a pooled
  connection can never carry one request's tenant into the next.
- Tenant and branch integrity is additionally enforced with composite foreign keys (same-tenant, same-branch).
- RLS is defence in depth. Authorization decisions are made by the PDP and signed assertions
  ([security.md](security.md)); RLS guarantees a mistake in application code cannot read another tenant's rows.

## 7. Cross-Service Data Rules

- A service reads and writes only its own schema. **No cross-service direct writes and no cross-schema foreign keys.**
  Identifiers of other services' entities are stored as plain UUID values and validated through APIs or events.
- Data needed from another service is obtained through its versioned API (service identity + assertions) or replicated by
  consuming its events into the consumer's own tables (for example `platform.hospital_directory`).
- Alembic: each service has its own `alembic.ini`, `migrations/` and a `version_table_schema` inside its own schema.
  Migrations run in the order `base` → `auth` → `tenant` → `authorization` → `platform`, one at a time (concurrent
  role/privilege DDL on `public` fails with "tuple concurrently updated"). Compose enforces this with
  `service_completed_successfully` dependencies, in development and production; a failed migration blocks everything
  that depends on it.

## 8. Limitations

- One PostgreSQL instance (single failure domain); no read replicas, partitioning or tested backup/restore procedure in
  this repository.
- Datastore TLS is implemented and unit-tested but not yet integration-validated against live TLS servers.
- The bundled PostgreSQL superuser is used by migration jobs; a dedicated, narrower "migration owner" role is not
  implemented.
- Reserved schemas (`patient`, `appointment`, `billing`, `pharmacy`, `notification`, `ai`) do not exist yet.
