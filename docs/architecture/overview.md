# UHMS Architecture Overview & Microservice Standards

## 1. Core Architectural Principles

1. **Modular Microservices:** Each business domain lives under `backend/services/<service_name>/` in its own branch and exposes versioned HTTP APIs + asynchronous domain events.
2. **Schema-per-Service Isolation:** Services share a single PostgreSQL instance during foundation/early stages, but each service strictly owns a single PostgreSQL schema and must never query or mutate another service's tables directly.
3. **Environment-Driven Configuration:** All configuration is loaded via `backend/config/config.py` using Pydantic v2 (`DevelopmentSettings`, `TestingSettings`, `ProductionSettings`). Hardcoded secrets are forbidden.
4. **Zero Business Coupling in Foundation:** `backend/common/`, `backend/config/`, and `backend/shared/` contain only cross-cutting technical infrastructure and shared contracts.

## 2. Standard Service Layout

Every future microservice under `backend/services/<service>/` must follow this structure and use simple filenames:

```text
backend/services/<service>/
├── main.py          # Calls create_service_app(...)
├── config.py        # Calls get_settings(service_name="...", postgres_schema="...")
├── database.py      # Declares Base = create_schema_base("<service>") & get_db_session
├── models.py        # SQLAlchemy 2.0 ORM models scoped to <service> schema
├── schemas.py       # Pydantic v2 request/response schemas
├── routes.py        # FastAPI APIRouter mounted under /api/v1
├── service.py       # Domain business logic
├── alembic.ini      # Service-isolated Alembic configuration
└── migrations/      # Service-isolated migration scripts
```

## 3. API Versioning & Standard Response Format

- **API Versioning:** Business endpoints are mounted under `API_V1_PREFIX` (`/api/v1`). OpenAPI schema is served at `/api/v1/openapi.json` with interactive docs at `/docs` and `/redoc`.
- **Health Probes:** `/health`, `/health/live`, and `/health/ready` are mounted at root (`/`) for standard container/Kubernetes probes.
  - `/health/live`: Process-only check; never queries external dependencies.
  - `/health/ready`: Verifies PostgreSQL (and Redis/RabbitMQ when enabled); returns `503` if any required dependency fails.
  - `/health`: Aggregate dependency summary.

### Standard Success Envelope (`ApiResponse`)

```json
{
  "success": true,
  "message": "OK",
  "data": {},
  "error": null,
  "correlation_id": "7d9c2a44-...",
  "meta": {
    "timestamp": "2026-12-12T12:00:00Z",
    "service": "base",
    "version": "0.1.0"
  }
}
```

### Standard Error Envelope

```json
{
  "success": false,
  "message": "Request validation failed.",
  "data": null,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Request validation failed.",
    "details": []
  },
  "correlation_id": "7d9c2a44-...",
  "meta": {
    "timestamp": "2026-12-12T12:00:00Z",
    "service": "base",
    "version": "0.1.0"
  }
}
```

## 4. Error Handling & Security Rules

- All services register `register_exception_handlers()` from `common.exceptions`.
- `SQLAlchemyError` returns `503` with `DATABASE_ERROR` and never leaks SQL statements or table names.
- Unhandled `Exception` returns `500` with `INTERNAL_SERVER_ERROR` and never exposes stack traces to clients.

## 5. Structured Logging & PHI/Secret Redaction

- Every HTTP request is assigned a correlation ID (`X-Correlation-ID` header or generated UUIDv4) via `CorrelationIdMiddleware`.
- Logs are emitted as structured JSON (`timestamp`, `level`, `service`, `correlation_id`, `logger`, `message`, `extra`).
- `common.logging.redact_sensitive_data()` automatically masks passwords, tokens, API keys, DSN credentials, and clinical/patient identifiers (`dob`, `ssn`, `diagnosis`, `prescription`, `patient_name`, `mrn`, `email`, `phone`). Services must never log raw request bodies or sensitive clinical fields.

---

## 6. System Architecture (implemented)

UHMS is a set of independently deployable FastAPI services behind one stateless gateway. All services share one
PostgreSQL database but each owns exactly one schema (see [database-schemas.md](database-schemas.md)). Services never
read or write another service's tables; they use versioned HTTP APIs (through signed service identity) or RabbitMQ
domain events.

| Service | Schema | Responsibility | Detail |
|---|---|---|---|
| `gateway` | none | Edge routing, JWT verification via JWKS, tenant-context validation, rate limiting, signed assertions | [security.md](security.md) |
| `base` | `base` | Foundation/verification service; no business tables | this document |
| `auth` | `auth` | Identity, sessions, passwords (Argon2id), EdDSA access tokens + JWKS, TOTP MFA | [authentication.md](authentication.md) |
| `tenant` | `tenant` | Hospitals, branches, memberships, tenant-context tokens | [tenant.md](tenant.md) |
| `authorization` | `authorization` | Policy decision point: RBAC, ABAC, separation of duties, break-glass, decision log | [authorization.md](authorization.md) |
| `platform` | `platform` | Super-admin control plane: plans, entitlements, onboarding, audit ledger | [platform.md](platform.md) |

**Redis** holds only derived, expiring state: session revocation markers, tenant-context gates, gateway rate-limit
counters, authorization snapshot caches and single-use assertion IDs. PostgreSQL remains the source of truth; when Redis
is unavailable the security paths **fail closed** (HTTP 503), they do not fall back to "allow".

**RabbitMQ** carries asynchronous domain events on the durable topic exchange `uhms.events` with dead-letter exchange
`uhms.events.dlx` (see [messaging-standards.md](messaging-standards.md)).

**Frontend**: a React/TypeScript SPA. In production it is static files served by nginx, which also reverse-proxies
`/api/` to the gateway; the browser only ever talks to nginx. The SPA contains no business mock data.

**External integrations and AI** are **planned**, not implemented. Principles for when they are built: every external
system is reached only through a dedicated service (never directly from the gateway or another domain service); AI is
*assistive only* — it may suggest, summarise or draft, a human actor remains accountable for every clinical or
financial decision, AI services receive the minimum data and run under the same tenant isolation and authorization
checks as any other service, and AI output is never written to a clinical record without explicit human confirmation.
The reserved `ai` schema holds no tables today.

### 6.1 High-level architecture

```mermaid
flowchart LR
  Browser["Browser (React SPA)"] -->|HTTPS| Nginx["frontend: nginx"]
  Nginx -->|"/api/ (X-Forwarded-For overwritten)"| GW["gateway (stateless)"]
  GW --> AUTH["auth"]
  GW --> TEN["tenant"]
  GW --> AUTHZ["authorization (PDP)"]
  GW --> PLAT["platform"]
  GW --> BASE["base"]
  subgraph Datastores
    PG[("PostgreSQL: one schema per service")]
    RD[("Redis")]
    MQ{{"RabbitMQ: uhms.events"}}
  end
  AUTH & TEN & AUTHZ & PLAT & BASE --> PG
  GW & AUTH & TEN & AUTHZ & PLAT --> RD
  AUTH & TEN & AUTHZ & PLAT & BASE --> MQ
  subgraph Planned["Planned (not implemented)"]
    PAT["patient / appointment / billing / pharmacy"]
    NOTIF["notification"]
    AI["ai (assistive only)"]
  end
  GW -. planned .-> PAT
  MQ -. planned .-> NOTIF
```

### 6.2 Authentication and authorization flow

```mermaid
sequenceDiagram
  participant C as Client
  participant G as gateway
  participant A as auth
  participant R as Redis
  participant S as target service
  participant Z as authorization (PDP)
  C->>G: POST /api/v1/auth/login (public route)
  G->>A: forward (rate limited)
  A-->>C: EdDSA access token (15 min) + opaque refresh token
  C->>G: request with Authorization Bearer token
  G->>A: fetch JWKS (cached)
  G->>R: session revoked? rate-limit counters
  Note over G,R: Redis unavailable means 503, never allow
  G->>S: X-Service-Authorization + X-Actor-Assertion (short-lived, audience = target)
  S->>S: verify service token, assertion, kid binding
  S->>Z: permission check with signed context (where enforced)
  Z-->>S: allow or deny (deny overrides)
  S-->>C: response (via gateway)
```

### 6.3 Tenant-context selection and validation

```mermaid
sequenceDiagram
  participant C as Client
  participant G as gateway
  participant T as tenant
  participant R as Redis
  C->>G: POST /api/v1/tenant/context/select (authenticated, no tenant yet)
  G->>T: forward with signed actor assertion
  T->>T: validate active membership, hospital, branch
  T->>R: store gates and issued-token record
  T-->>C: tenant-context token (separate tenant JWKS, bound to session)
  C->>G: business request + X-Tenant-Context
  G->>R: validate token, membership version, tenant and branch gates
  G->>G: tenant_id and branch_id go into the actor assertion
  Note over G: Missing or stale gate state fails closed
```

### 6.4 Service communication and event flow

```mermaid
flowchart LR
  subgraph Producers
    AUTHP["auth: outbox_events"]
    TENP["tenant: outbox_events"]
    PLATP["platform: outbox_events"]
    AZP["authorization: outbox_events"]
  end
  AUTHP & TENP & PLATP & AZP -->|"relay: SKIP LOCKED, publisher confirms"| EX{{"uhms.events (topic)"}}
  EX -->|"auth.user.*, tenant.*"| QA["authorization.domain_events"]
  EX -->|"auth.user.status_changed, authorization.rollout.updated, platform.subscription.limits_updated"| QT["tenant.auth_events"]
  EX -->|"events from auth, tenant and authorization (see platform/main.py)"| QP["platform.domain_events"]
  QA & QT & QP -->|"failed after 3 attempts"| DLX{{"uhms.events.dlx"}}
  DLX --> DLQ["queue.dlq (operator replay)"]
```

Binding keys per consumer are configuration (for example `AUTHZ_CONSUMER_BINDING_KEYS`); the diagram shows the
intent, `backend/services/*/main.py` is authoritative.

### 6.5 Database ownership and isolation

```mermaid
flowchart TB
  subgraph PG["PostgreSQL database"]
    SB["schema base"]
    SA["schema auth"]
    ST["schema tenant (FORCE RLS)"]
    SZ["schema authorization (FORCE RLS)"]
    SP["schema platform (FORCE RLS)"]
  end
  RB["svc_base (USAGE only)"] --> SB
  RA["svc_auth"] --> SA
  RT["svc_tenant_runtime / svc_tenant_internal"] --> ST
  RZ["svc_authz_runtime / _platform / _internal"] --> SZ
  RP["svc_platform_runtime / _internal"] --> SP
  MIG["admin role (migrate containers only)"] -.->|"creates roles, runs Alembic"| PG
```

### 6.6 Deployment architecture (`docker-compose.prod.yml`)

```mermaid
flowchart LR
  Internet --> TLSProxy["TLS terminator / load balancer (operator-provided)"]
  TLSProxy --> FE["frontend (nginx, non-root, read-only)"]
  FE --> GW["gateway"]
  GW --> SVC["auth, tenant, authorization, platform, base"]
  MIGR["*-migrate one-shot jobs (admin credential)"] --> EXT
  SVC -->|"verified TLS, DATASTORE_TLS_REQUIRED"| EXT[("External PostgreSQL, Redis, RabbitMQ")]
  GW -->|TLS| EXT
  SEC[("Docker secrets: /run/secrets")] -.-> SVC
  OPT["docker-compose.prod.infra.yml: bundled plaintext datastores (local/test only)"] -.-> EXT
```

Each `*-service` starts only after its own `*-migrate` job completed successfully; migrations run strictly in sequence
(`base` → `auth` → `tenant` → `authorization` → `platform`). Serving containers never receive the database administrator
credential. See [deployment.md](../operations/deployment.md).

## 7. Health, Metrics and Operability

`/health/live` (process only), `/health/ready` (required dependencies and background workers) and `/health` are exposed
by every service. Optional Prometheus metrics at `/metrics` are token-protected and disabled by default; see
[observability.md](../operations/observability.md).
