# Production Deployment and Operations

`docker-compose.prod.yml` is a **standalone** file (not an override of the development file). It deploys the
application services only; PostgreSQL, Redis and RabbitMQ are external, configurable endpoints.

## 1. Requirements

- Docker Engine with Compose v2, access to build the images (or a registry with them), outbound access for the build.
- External PostgreSQL 16, Redis and RabbitMQ with TLS, and their CA certificate(s) (section 3).
- A TLS-terminating reverse proxy / load balancer in front of the frontend container (the stack serves plain HTTP on
  `FRONTEND_PORT`; HSTS only takes effect over HTTPS). Not provided here.
- Secrets as files (section 2) and a non-secret `.env.production`.

## 2. Configuration and secrets

```bash
cp .env.production.example .env.production        # non-secret settings only; edit hosts, PUBLIC_ORIGIN, ports
# create one file per secret under $UHMS_SECRETS_PATH (default ./deploy/secrets); see deploy/secrets/README.md
```

- Production never reads `backend/.env`; the dotenv layer is removed entirely when `APP_ENV=production`, and
  `APP_ENV=production` found only in a dotenv file is a startup error.
- Secrets are Docker secrets mounted at `/run/secrets` and loaded through `UHMS_SECRETS_DIR`. Each container is given only
  its own (the gateway holds no database or broker credentials; no serving container receives the administrator
  password). A secret name must never appear in `environment:` — an empty variable would override the file.
- Production refuses to start with missing keys/passwords, weak or placeholder passwords, identical role passwords,
  `DEBUG=true`, or wildcard CORS with credentials.
- Do not copy real values into the repository, tickets or chat; `deploy/secrets/*` and `deploy/tls/*` are git-ignored.

## 3. TLS to datastores

`DATASTORE_TLS_REQUIRED` defaults to `true` in the production file: each service fails to start unless PostgreSQL, Redis
and RabbitMQ are configured for TLS with a readable CA file (`*_TLS_CA_FILE`, mounted read-only from `deploy/tls`
at `/run/tls`) and URLs use `rediss://` / `amqps://`. Certificates and hostnames are always verified, minimum TLS 1.2,
optional client certificates (`*_TLS_CLIENT_CERT_FILE` + `*_TLS_CLIENT_KEY_FILE`). There is no switch to disable
verification. Reference: [deploy/tls/README.md](../../deploy/tls/README.md).

> **Validation status:** the client-side TLS code is unit-tested, including real handshakes and failures for a wrong CA or
> hostname, and start-up fails closed against a plaintext server. **A live TLS-enabled PostgreSQL/Redis/RabbitMQ
> integration run has not been performed.** Do the first production-like deployment in a staging environment.

## 4. Start, order and migrations

```bash
docker compose --env-file .env.production -f docker-compose.prod.yml up -d --build
```

- Migrations run as one-shot `*-migrate` containers (`PROCESS_ROLE=migrate`, which can never start a serving app),
  **sequentially**: `base-migrate` → `auth-migrate` → `tenant-migrate` → `authorization-migrate` → `platform-migrate`.
  Each service waits for `service_completed_successfully` of its own migrate job; a failed migration stops its
  dependents, and Compose exits non-zero.
- Re-run one migration manually: `docker compose --env-file .env.production -f docker-compose.prod.yml run --rm auth-migrate`.
- Data stores unavailable: migrate and service containers fail at start rather than running degraded.
- **Bundled datastores (local/test only):** add `-f docker-compose.prod.infra.yml` and set
  `DATASTORE_TLS_REQUIRED=false`. Services then depend on healthy datastores (`service_healthy`), never silently start
  without them. These datastores are plaintext and must not be used for real data.

## 5. Container hardening (already in the file)

Non-root user, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, `init`, bounded `json-file` logs, `/tmp`
as `noexec` tmpfs, no source bind mounts, fixed proxy trust (`FRONTEND_IP`) for client-IP handling, gateway bound to
loopback (`GATEWAY_BIND`). Images are pinned by tag and dependencies by `backend/constraints*.txt`.

## 6. Upgrades and rollback

1. Build and test (CI: backend, frontend, docker, security workflows).
2. Back up PostgreSQL first (see section 7); migrations are forward-only in practice — downgrade scripts exist and are
   exercised in CI (`scripts/ci/check_migrations.sh`: upgrade → downgrade → upgrade) but a data-destroying downgrade must
   never be the rollback plan for production.
3. `up -d --build` pulls the new images, runs the migration chain, then replaces services.
4. Roll back by redeploying the previous image tag. Migrations must stay backward compatible with the previous release
   for one version (expand/contract) — a review requirement, not an automated check.

## 7. Backup and recovery considerations

This repository does **not** implement backups. Operators must provide: PostgreSQL backups with point-in-time recovery and
periodic restore tests (the schema-per-service layout means one restore covers all services; Redis holds only
re-derivable state and RabbitMQ holds in-flight events); secure storage of the secret files and CA certificates;
a procedure for rotating signing keys (publish the new public key via `AUTH_JWT_PUBLIC_KEYS_JSON`/the service registry
before switching the private key). After restoring PostgreSQL, pending outbox rows are re-published (at least once), so
consumers must stay idempotent. Dead-letter queues should be inspected after any outage.

## 8. Health and monitoring

Probe `/health/live` (liveness) and `/health/ready` (readiness) of each service; the frontend exposes `/healthz`. Metrics
and alerting: [observability.md](observability.md).

## 9. Troubleshooting

| Symptom | Likely cause |
|---|---|
| Compose: `required variable ... is missing` | a required `.env.production` value or a `:?` check failed |
| Service exits: "DATASTORE_TLS_REQUIRED ... must be true" / "is not a file" | TLS enabled but CA file missing under `deploy/tls` |
| Service exits: "rejected SSL upgrade" | the datastore is not speaking TLS |
| Migration job exits non-zero | read `docker compose ... logs <name>-migrate`; dependents will not start |
| Many requests share one rate-limit bucket | proxy trust misconfigured; `FRONTEND_IP` must be the nginx container address |
| `503 AUTH_DEPENDENCY_UNAVAILABLE` | Redis unreachable (security paths fail closed) |
