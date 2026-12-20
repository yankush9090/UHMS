# UHMS Phase 0 Security Foundations & Authentication (`auth`) Architecture

## 1. Scope & Service Boundaries

The Authentication and Identity (`auth`) microservice establishes **who an actor is** across the Universal Hospital Management System (UHMS). It does **not** issue or evaluate roles, permissions, RBAC, or ABAC policies (those belong strictly to the future `authorization` service).

- **Service name:** `auth` (`backend/services/auth/`)
- **Owned PostgreSQL schema:** `auth`
- **Runtime PostgreSQL role:** `svc_auth` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, non-owner of `auth`)
- **Alembic isolation:** `backend/services/auth/alembic.ini` and `backend/services/auth/migrations/` (`version_table_schema="auth"`)

## 2. Phase 0 Shared Security & Event Foundations

### 2.1 Immutable Actor Context (`backend/shared/context.py`)

`ActorContext` (frozen Pydantic v2 model) propagates verified identity metadata through a request-scoped `ContextVar` (`actor_context_ctx`) into structured logs and service dependencies:

- `user_id` (`UUID | None`)
- `session_id` (`UUID | None`)
- `actor_type` (`user` | `service` | `anonymous`)
- `service_name` (`str | None`)
- `tenant_id` (`UUID | None`)
- `branch_id` (`UUID | None`)
- `correlation_id` (`str | None`)

### 2.2 Gateway Edge Security Contract (`backend/gateway/`)

1. **Multi-Service Routing:** `/api/v1/auth/*` forwards to `AUTH_SERVICE_URL`; `/api/v1/info` and `/api/v1/ping` forward to `BASE_SERVICE_URL`.
2. **Internal Route Block:** Any client request matching `/api/v1/internal/*` is rejected at the Gateway.
3. **Header Stripping:** Reserved identity/assertion headers (`X-User-ID`, `X-Session-ID`, `X-Tenant-ID`, `X-Branch-ID`, `X-Actor-Type`, `X-Service-Authorization`, `X-Actor-Assertion`) supplied by clients are stripped before upstream forwarding.
4. **Public Allowlist:** Only explicit public endpoints (`GET /api/v1/info`, `GET /api/v1/ping`, `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `POST /api/v1/auth/password/forgot`, `POST /api/v1/auth/password/reset`, `GET /api/v1/auth/.well-known/jwks.json`) bypass Gateway JWT authentication.
5. **Protected Routes & Fail-Closed Redis:** All other `/api/v1/*` routes verify the caller's EdDSA (`Ed25519`) JWT via JWKS (`JWKSKeyStore`), check Redis edge rate limits, and verify session revocation status (`revoked:session:<session_id>`). When Redis is unavailable, protected requests and throttled endpoints **fail closed** with `503 AUTH_DEPENDENCY_UNAVAILABLE`.
6. **Signed Internal Assertions:** For authenticated upstream calls, the Gateway mints short-lived audience-restricted EdDSA assertions:
   - `X-Service-Authorization` (`aud = <target_service>`)
   - `X-Actor-Assertion` (`aud = <target_service>`, carrying validated `sub`/`sid`/`actor_type`)

### 2.3 Transaction-Local PostgreSQL Context (`backend/common/database.py`)

`DatabaseManager.session(tenant_id=..., user_id=...)` sets `app.current_tenant_id` and `app.current_user_id` via PostgreSQL `set_config(..., is_local=true)` inside an explicit transaction block so pooled connections never leak security context between requests.

### 2.4 Transactional Outbox & RabbitMQ Reliability (`backend/common/outbox.py`, `backend/common/rabbitmq.py`)

- Services persist domain events to their own `<schema>.outbox_events` table in the same SQL transaction as business state changes.
- `relay_outbox_batch()` claims pending events using `SELECT ... FOR UPDATE SKIP LOCKED`, publishes via `uhms.events` topic exchange, and retries with exponential backoff before marking `failed`.
- `declare_service_queue()` configures primary service queues paired with `uhms.events.dlx` dead-letter queues (`<queue>.dlq`), and `ProcessedEventMixin` supports consumer idempotency.

## 3. Cryptography, Tokens & Fail-Closed Policies

- **Access Tokens:** Signed JWTs using **EdDSA (`Ed25519`)** with `kid` header (`AUTH_JWT_KEY_ID`), 15-minute default TTL (`AUTH_ACCESS_TOKEN_TTL_SECONDS=900`), claims `iss`, `aud`, `sub`, `sid`, `jti`, `iat`, `exp`, `token_type="access"`, `amr`, `ver`. Public keys are exposed at `GET /api/v1/auth/.well-known/jwks.json` with overlapping key rotation support via `AUTH_JWT_PUBLIC_KEYS_JSON`.
- **Passwords:** Hashed with **Argon2id** (`argon2-cffi`). Policy enforces 12-128 chars (`AUTH_PASSWORD_MIN_LENGTH` / `AUTH_PASSWORD_MAX_LENGTH`), uppercase, lowercase, digit, and special character classes, plus common-password rejection. Failed logins execute dummy Argon2id verification on unknown users to eliminate timing user enumeration.
- **Refresh Tokens:** Opaque 256-bit random tokens stored as SHA-256 hashes. Rotation executes atomically inside `SELECT ... FOR UPDATE` and revokes the entire token family + session if token reuse is detected (`auth.token.reuse_detected.v1`).
- **Password Reset Delivery:** Forgot-password requests generate a single-use 15-minute token stored as a SHA-256 hash, return a uniform `202` response regardless of account existence, and write an **AES-256-GCM encrypted delivery payload** (`auth.password.reset_requested.v1`) into `auth.outbox_events` for the future `notification` service. Plaintext reset tokens are never logged or returned in API responses.

## 4. Database Schema (`auth`)

Tables created by `backend/services/auth/migrations/versions/0001_initial_auth_schema.py`:

| Table | Purpose |
|---|---|
| `auth.users` | Global identity (`email`, optional `username`, `phone_e164`, `status`, lockout counters, `auth_version`, partial unique indexes on `lower(email)` / `lower(username)` where `deleted_at IS NULL`) |
| `auth.user_credentials` | Argon2id `password_hash`, `password_changed_at` (1-to-1 with `auth.users`) |
| `auth.sessions` | Device sessions, sliding expiration, IP/User-Agent hash, revocation metadata |
| `auth.refresh_tokens` | Single-use SHA-256 refresh tokens bound to `family_id` & `session_id` |
| `auth.password_reset_tokens` | Single-use SHA-256 reset tokens with 15-minute expiry |
| `auth.outbox_events` | Transactional outbox table for reliable RabbitMQ event publishing |
| `auth.processed_events` | Idempotency ledger for internal operations and future consumers |

> Note: `auth.users` and `auth.user_credentials` are platform-global identities and intentionally do **not** have tenant RLS applied at this phase.

## 5. API Endpoints & Error Codes

### Public Endpoints (`/api/v1/auth/*` via Gateway)

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /api/v1/auth/.well-known/jwks.json` | Public | Returns public Ed25519 JWKS (`Cache-Control: public, max-age=300`) |
| `POST /api/v1/auth/login` | Public + IP Rate Limit | Authenticates email/username + password, returns access & refresh tokens |
| `POST /api/v1/auth/refresh` | Public (Refresh Token) | Atomically rotates refresh token and issues new access token |
| `POST /api/v1/auth/logout` | Bearer Access JWT | Revokes current session in DB and Redis |
| `POST /api/v1/auth/logout-all` | Bearer Access JWT | Revokes all active sessions for current user |
| `GET /api/v1/auth/me` | Bearer Access JWT | Returns current non-sensitive `UserPublic` identity |
| `GET /api/v1/auth/sessions` | Bearer Access JWT | Lists active device sessions |
| `DELETE /api/v1/auth/sessions/{session_id}` | Bearer Access JWT | Revokes a specific owned session |
| `POST /api/v1/auth/password/change` | Bearer Access JWT | Verifies current password, updates hash, revokes other sessions |
| `POST /api/v1/auth/password/forgot` | Public + IP Rate Limit | Uniform `202` response; enqueues AES-256-GCM encrypted reset outbox event |
| `POST /api/v1/auth/password/reset` | Public (Reset Token) | Validates single-use reset token, updates password, revokes all sessions |

### Internal Service-Only Endpoints (`/internal/v1/auth/*` — Blocked at Gateway)

| Method & Path | Auth | Purpose |
|---|---|---|
| `POST /internal/v1/auth/users` | `X-Service-Authorization` + optional `Idempotency-Key` | Provisions global identity without exposing public registration |
| `POST /internal/v1/auth/users/{user_id}/unlock` | `X-Service-Authorization` | Unlocks a locked user account with mandatory audit reason |

### Standard Error Codes

- `401 AUTH_UNAUTHENTICATED` / `AUTH_INVALID_CREDENTIALS`
- `403 FORBIDDEN`
- `404 NOT_FOUND`
- `409 CONFLICT`
- `422 VALIDATION_ERROR`
- `423 AUTH_ACCOUNT_LOCKED`
- `429 AUTH_RATE_LIMITED`
- `503 AUTH_DEPENDENCY_UNAVAILABLE` (fail-closed Redis or upstream/database failure)

## 6. Outbox Domain Events (`auth`)

- `auth.user.registered.v1`
- `auth.login.succeeded.v1`
- `auth.login.failed.v1`
- `auth.account.locked.v1`
- `auth.token.reuse_detected.v1`
- `auth.session.revoked.v1`
- `auth.password.changed.v1`
- `auth.password.reset_requested.v1` (contains AES-256-GCM encrypted `ciphertext`, `nonce`, `kid`, `alg`)
- `auth.user.status_changed.v1`

## 7. Migrations & Verification Commands

```bash
# Validate Compose & run isolated auth migrations
docker compose config --quiet
docker compose run --rm auth-migrate

# Check current auth schema migration revision
docker compose run --rm --no-deps auth-migrate alembic -c /app/services/auth/alembic.ini current

# Run unit + integration tests inside the auth-service container on the Compose network
docker run --rm -u 0 --network uhms_uhms-network --env-file .env -v "${PWD}:/workspace" -w /workspace -e PYTHONPATH=/workspace/backend -e INTEGRATION_TESTS=1 uhms-auth-service:latest sh -c "pip install --no-cache-dir -q -r /workspace/backend/requirements-dev.txt && pytest -v"
```
