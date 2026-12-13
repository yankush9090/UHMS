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
| `base` | `base` | Created (`0001_initial_base_schema`) | Foundation verification & `base.alembic_version` only; zero business tables |
| `auth` | `auth` | Created (`0001_initial_auth_schema`) | Global authentication identity, sessions, tokens; runtime role `svc_auth` |
| `tenant` | `tenant` | Created (`0001_initial_tenant_schema` -> `0003_tenant_dual_roles`) | Multi-hospital, branches, departments, facilities, memberships, context revocations; `FORCE ROW LEVEL SECURITY` + separate `svc_tenant_runtime` & `svc_tenant_internal` roles |
| `patient` | `patient` (future branch) | Reserved | Patient demographics & registry |
| `appointment` | `appointment` (future branch) | Reserved | Scheduling & visits |
| `billing` | `billing` (future branch) | Reserved | Invoices, claims, payments |
| `pharmacy` | `pharmacy` (future branch) | Reserved | Medications & dispensing |
| `notification` | `notification` (future branch) | Reserved | Email/SMS/push delivery logs |
| `ai` | `ai` (future branch) | Reserved | Clinical/operational AI workflows |

## 3. Connection Pooling & Transaction Management

- `common.database.DatabaseManager` configures connection pooling via `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_POOL_TIMEOUT`, `DB_POOL_RECYCLE`, and `pool_pre_ping=True`.
- `asyncpg` connections set `search_path=<service_schema>,public`.
- Request handlers obtain an `AsyncSession` via `get_db_session`, which commits automatically on success and rolls back on exception.

## 4. Production Schema Change Policy

- Never modify production schemas manually with ad-hoc DDL.
- Every schema change must be captured in a peer-reviewed Alembic migration (`alembic upgrade head`).
