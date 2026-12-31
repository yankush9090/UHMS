# API Standards

Describes what the services implement today; gaps are listed at the end rather than presented as standards.

## 1. Versioning and routing

- All business endpoints live under `/api/v1` (`API_V1_PREFIX`). The OpenAPI document of each service is served at
  `/api/v1/openapi.json`, with interactive docs at `/docs` and `/redoc` on the service itself. **There is no `/api/v2`**;
  a breaking change must introduce a new prefix, not alter `v1`.
- Browsers reach services only through the gateway at `/api/v1/<service>/...`. Routing is by first path segment:

| Path prefix | Upstream |
|---|---|
| `/api/v1/auth/*` | `auth` |
| `/api/v1/tenant/*` | `tenant` |
| `/api/v1/authorization/*` | `authorization` |
| `/api/v1/platform/*` | `platform` |
| `/api/v1/info`, `/api/v1/ping` | `base` |
| `/api/v1/gateway/info` | the gateway itself |
| `/api/v1/internal/*` | **rejected (404)**: internal endpoints are service-to-service only (`/internal/v1/...`) |

- Health probes (`/health`, `/health/live`, `/health/ready`) are served at the root of each service and are not routed
  by the gateway for clients.

## 2. Authentication and authorization expectations

- Public (no token): `GET /info`, `GET /ping`, `POST /auth/login`, `/auth/refresh`, `/auth/password/forgot`,
  `/auth/password/reset`, and the two JWKS documents. Everything else needs `Authorization: Bearer <access token>`.
- Tenant-scoped endpoints additionally need `X-Tenant-Context: <tenant-context token>` obtained from
  `POST /tenant/context/select`. A few authenticated routes work without one (`/tenant/my-tenants`,
  `/tenant/context/select|clear`; `/authorization/my-permissions` accepts it optionally).
- Fine-grained permission checks are made by the owning service against the Authorization PDP; the gateway only
  authenticates and routes. Clients must treat `401` (authenticate again), `403` (not permitted) and `503` with a
  `*_DEPENDENCY_UNAVAILABLE` code (retry later) differently.

## 3. Response envelope and errors

Every response from a service uses `ApiResponse` (`backend/shared/schemas.py`):
`success`, `message`, `data`, `error {code, message, details}`, `correlation_id`, `meta {timestamp, service, version}`
(examples in [overview.md](overview.md)).

| Status | Typical `error.code` | Meaning |
|---|---|---|
| 400 / 422 | `VALIDATION_ERROR` (+ `details` per field) | invalid input (Pydantic validation) |
| 401 | `INVALID_CREDENTIALS`, token errors | not authenticated |
| 403 | specific codes, e.g. `GATEWAY_CALLER_REQUIRED` | authenticated but not allowed |
| 404 | `NOT_FOUND` | missing resource or unknown/internal route |
| 409 | specific conflict codes | state conflict |
| 423 | `ACCOUNT_LOCKED` | account locked |
| 429 | rate-limit code | throttled; back off and retry |
| 500 | `INTERNAL_SERVER_ERROR` | never contains a stack trace |
| 503 | `DATABASE_ERROR`, `*_DEPENDENCY_UNAVAILABLE` | dependency down; security paths fail closed |

SQL text, table names and stack traces are never returned.

## 4. Correlation IDs

`X-Correlation-ID` is accepted from the client (otherwise a UUIDv4 is generated), propagated by the gateway to every
upstream, bound to every log record, included in the JSON body and returned as a response header. Events carry
`correlation_id` and `causation_id` ([messaging-standards.md](messaging-standards.md)). Clients should log it for support.

## 5. Idempotency

Only endpoints that document it are idempotent. Today the `Idempotency-Key` request header is implemented by the
`auth`, `tenant` and `platform` services for specific write endpoints (search `Idempotency-Key` in `backend/services/*/routes.py`);
hospital onboarding is additionally crash-safe through workflow identifiers ([platform.md](platform.md)). Event consumers are idempotent
by `event_id`. Clients must not assume other `POST` endpoints are safe to retry.

## 6. Pagination

There is **no common pagination envelope**. Some list endpoints (for example in `authorization` and `platform`) accept
`limit` (default 50, maximum 200); others return complete lists. Cursor/offset conventions are not standardised yet.

## 7. Request validation

Request bodies and query parameters are Pydantic v2 models; unknown or malformed input fails with `422`
`VALIDATION_ERROR`. The gateway enforces a maximum request body size (`GATEWAY_MAX_BODY_BYTES`, default 1 MiB) and strips reserved identity headers
before forwarding.

## 8. Internal service communication

Service-to-service calls use plain HTTP on the private network with `X-Service-Authorization` (+ `X-Actor-Assertion` /
`X-Resource-Assertion` where acting for a user) — see [security.md](security.md). Internal routes live under
`/internal/v1/<service>/...` and require a service identity; they are not reachable from the Internet.

## 9. Known gaps

- No shared pagination, filtering or sorting convention.
- Idempotency keys are not generalised across services.
- Error codes are not yet catalogued in one place (each service document lists its own).
- No API deprecation/sunset policy or `Deprecation` headers yet.
- OpenAPI schemas are generated per service; the gateway does not aggregate them.
