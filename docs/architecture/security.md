# Security Architecture

This document summarises the security controls that exist in the repository today and the gaps that remain. Per-service
detail lives in [authentication.md](authentication.md), [tenant.md](tenant.md), [authorization.md](authorization.md)
and [platform.md](platform.md). No secret values appear in this document or anywhere in the repository; variable and
file *names* only.

## 1. Trust boundaries

1. **Internet → nginx (frontend)**: the only public listener. nginx serves the SPA with security headers and proxies
   only `/api/` to the gateway. `/metrics`, `/docs` of services and `internal` routes are not reachable through it.
2. **nginx → gateway**: nginx *overwrites* `X-Forwarded-For` with the real peer address; uvicorn trusts forwarded
   headers only from the frontend container IP (`--forwarded-allow-ips`), so a client cannot choose its rate-limit
   bucket.
3. **gateway → services**: the gateway strips client-supplied identity headers (`X-User-ID`, `X-Tenant-ID`,
   `X-Actor-Assertion`, ...), blocks `/api/v1/internal/*`, and attaches freshly minted signed assertions.
4. **services → datastores**: per-service least-privilege PostgreSQL roles, Redis/RabbitMQ passwords, optional verified
   TLS (section 9).

## 2. Authentication (`auth`)

- Access tokens: JWT signed with **Ed25519 (EdDSA)**, `kid` header, 15-minute default lifetime, claims `iss`, `aud`,
  `sub`, `sid` (session), `jti`, `amr`. Public keys are published as **JWKS** (`/api/v1/auth/.well-known/jwks.json`);
  key rotation overlaps via `AUTH_JWT_PUBLIC_KEYS_JSON`.
- Passwords: **Argon2id**, length 12–128, character-class policy, common-password rejection, dummy verification for
  unknown users (no timing-based enumeration).
- Refresh tokens: opaque 256-bit values stored only as SHA-256 hashes; rotation is atomic and **reuse revokes the whole
  token family and session**.
- Password-reset tokens: single use, 15 minutes, hashed; the delivery payload is AES-256-GCM encrypted in the outbox;
  the response is uniform whether or not the account exists.
- Tokens are audience-restricted. Service tokens and actor assertions carry `aud = <target service>`; a token minted for
  one service is rejected by another.

## 3. Session revocation and Redis fail-closed behaviour

Logout, refresh-reuse and administrative suspension write a revocation marker (`revoked:session:<sid>`) to Redis. The
gateway checks it on every protected request. If Redis cannot be reached the gateway returns **503
`AUTH_DEPENDENCY_UNAVAILABLE`**; it never treats an unreachable revocation store as "not revoked". The same rule applies
to rate limiting and to authorization caches (`AUTHZ_DEPENDENCY_UNAVAILABLE`).

## 4. Tenant and branch context

After login a user selects a hospital (and optionally a branch). The `tenant` service validates the membership and mints
a **tenant-context token** signed with a separate key pair (its own JWKS) and bound to the exact session. Clients send it
as `X-Tenant-Context`. The gateway validates signature, session binding, membership version and Redis gates
(membership revoked, tenant/branch suspended). Revocation therefore takes effect without waiting for token expiry.
Details and the temporary bootstrap-owner guard: [tenant.md](tenant.md).

## 5. Authorization (PDP / PEP)

The `authorization` service is the policy decision point. Evaluation is *deny-overrides* in a fixed order: identity
binding → hard tenant/branch boundary and revocation → explicit user denies → ABAC denies → dynamic separation of duties
→ step-up MFA requirement → RBAC grants (or an eligible break-glass session) → mandatory ABAC allow conditions. RBAC
supports hierarchical roles with scope containment (tenant, branch, department, user) and a delegation ceiling so an
administrator cannot grant more than they hold. Enforcement is per-tenant rollout-controlled
(`authz_enforcement_mode`, monotonic `rollout_version`). Decision logs are PHI-free. Redis caches are fenced by
PostgreSQL version rows so a stale cache can never override a pending revocation.

## 6. Signed internal identity

- **Service token** (`X-Service-Authorization`) identifies the calling service; **actor assertion**
  (`X-Actor-Assertion`) carries the verified end user (`sub`, `sid`, tenant, branch, `amr`); **resource assertion**
  authorises a specific cross-service resource access and is single use (`jti` consumed atomically in Redis,
  replay → `403 RESOURCE_ASSERTION_REPLAY`).
- A **service trust registry** (`SERVICE_PUBLIC_KEYS_JSON`) binds each `kid` pattern (`svc-<service>-v*`, `gw-*`) to one
  service and token purpose. A key cannot be used for another service or purpose. Only public keys are distributed;
  each private key reaches only its owner container.

## 7. MFA, freshness and break-glass

TOTP MFA factors are encrypted at rest (AES-256-GCM, separate key); recovery codes are keyed hashes. A successful MFA
challenge adds `mfa` to `amr` and records `mfa_verified_at`; permissions that require step-up are denied unless the
assertion shows MFA. Break-glass access is time-boxed, bound to a concrete resource in the caller's tenant (wildcards are
rejected) and recorded in the authorization schema.

## 8. Audit logging

`authorization.decision_logs` (PHI-free decision record), `platform.platform_audit_logs` and the append-only
subscription ledger are database records; application logs are structured JSON with correlation IDs and automatic
redaction of passwords, tokens, keys and clinical identifiers (`common.logging.redact_sensitive_data`). Request bodies
are never logged. There is no tamper-evident/WORM audit store yet (see limitations).

## 9. Data protection: RLS, roles, secrets, TLS

- **PostgreSQL**: one schema per service, service-specific `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` roles,
  `FORCE ROW LEVEL SECURITY` on tenant-scoped tables in `tenant`, `authorization` and `platform`, transaction-local
  context (`set_config(..., true)`). The `base` service runs as `svc_base` (login + `USAGE` on schema `base`, nothing
  else). The administrator role is used only by one-shot `*-migrate` jobs. See [database-schemas.md](database-schemas.md).
- **Secrets**: production reads credentials and private keys from files (`/run/secrets`, Docker secrets) via
  `UHMS_SECRETS_DIR`; secrets are never in `environment:`, images or dotenv files. The production process never loads
  `backend/.env`. Each container receives only the variables it needs; `scripts/check_env_isolation.py` enforces it.
  Production refuses weak/default passwords, `DEBUG=true` and wildcard CORS with credentials.
- **TLS to datastores**: `DATASTORE_TLS_REQUIRED` (default `true` in `docker-compose.prod.yml`) makes startup fail
  unless PostgreSQL, Redis and RabbitMQ use TLS with certificate **and hostname verification**, TLS ≥ 1.2 and a
  configurable CA. There is deliberately no "skip verification" setting. See [deploy/tls/README.md](../../deploy/tls/README.md).
- **Rate limiting**: the gateway counts requests per client IP in Redis (default 120/min; 60/min for platform routes),
  and sensitive auth endpoints are throttled separately.
- **Metrics**: `/metrics` is off by default, requires a bearer token when on, is never routed by gateway or nginx, and
  uses only low-cardinality labels (no user, tenant or patient identifiers). See
  [observability.md](../operations/observability.md).

## 10. Limitations and gaps (honest status)

- **TLS integration is not demonstrated end to end.** The client side is unit-tested (including real handshakes and
  failure on wrong CA/hostname) and fails closed against plaintext servers, but a live TLS-enabled PostgreSQL, Redis and
  RabbitMQ stack has not been exercised. Treat production TLS as *implemented, not yet integration-validated*.
- Service-to-service HTTP inside the Docker network is plain HTTP. Identity is authenticated by signed assertions, but
  there is no mTLS or encryption between services; rely on network isolation or a service mesh if required.
- Docker secrets in plain Compose are files with mode `0444` inside a restricted directory; there is no automated key
  rotation and no external KMS/HSM integration.
- No tamper-evident audit store, no SIEM export, no WAF/DDoS protection (operator responsibility at the edge).
- Quarantined dead-letter messages have no self-service recovery API (operator procedure only; see
  [authorization.md](authorization.md)).
- Bundled datastores in `docker-compose.prod.infra.yml` are plaintext and for local/test use only.
- The temporary `is_bootstrap_owner` guard in `tenant` remains until the Authorization rollout replaces it.
