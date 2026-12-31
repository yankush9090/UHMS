# UHMS — Universal Hospital Management System

Enterprise multi-hospital, multi-branch SaaS platform: a **FastAPI** microservice backend (PostgreSQL with one
schema per service, Redis, RabbitMQ) behind a stateless API gateway, and a **React + TypeScript** frontend.

## What is implemented

| Component | Role |
|---|---|
| `gateway` | Stateless edge: JWT verification, rate limiting, route allow-list, signed internal assertions |
| `base` | Foundation/verification service (owns the `base` schema, no business tables) |
| `auth` | Identity, sessions, Argon2id passwords, EdDSA tokens + JWKS, TOTP MFA |
| `tenant` | Hospitals, branches, memberships, tenant-context tokens |
| `authorization` | Policy decision point (RBAC + ABAC, SoD, break-glass, decision log) |
| `platform` | Super-admin control plane (plans, entitlements, onboarding, audit ledger) |
| `frontend` | React SPA, served by nginx in production |

Clinical/business modules (patient, appointment, billing, pharmacy, notification, AI) are **not implemented yet**;
their schema names are only reserved. See [system architecture](docs/architecture/overview.md).

## Repository layout

```text
backend/        common/ (app factory, DB, Redis, RabbitMQ, outbox, security, metrics), config/, gateway/, shared/, services/<name>/
frontend/       React/Vite app, Dockerfile (dev/build/prod targets), nginx.conf
tests/          unit/ (no infrastructure) and integration/ (isolated PostgreSQL, Redis, RabbitMQ)
deploy/         secrets/ and tls/ mounting guides, monitoring/ (Prometheus, Grafana)
scripts/        test-integration.{sh,ps1}, check_env_isolation.py, update_constraints.sh, ci/
docs/           architecture/, development/, operations/, prd/
docker-compose.yml            development stack
docker-compose.test.yml       isolated integration-test stack
docker-compose.prod.yml       production application stack (external datastores)
docker-compose.prod.infra.yml opt-in bundled datastores for local/test use of the production file
docker-compose.monitoring.yml optional Prometheus + Grafana
```

## Quick start (development)

Requires Docker with Compose v2. Configuration is split by owner; see
[environment configuration](docs/development/environment.md).

```bash
cp .env.example .env                   # Compose + shared infrastructure (ports, datastore credentials)
cp backend/.env.example backend/.env   # backend configuration (edit the placeholder secrets)
cp frontend/.env.example frontend/.env # optional, public VITE_* values only
docker compose --env-file .env --env-file backend/.env up --build -d
```

Both `--env-file` arguments are required; Compose stops with a clear error if `backend/.env` is missing.

- Frontend: `http://localhost:5173` (configurable via `FRONTEND_PORT`)
- Gateway info: `http://localhost:8080/api/v1/gateway/info`
- BASE service health / docs: `http://localhost:8000/health/ready`, `http://localhost:8000/docs`

## Documentation

Start with the [documentation index](docs/README.md).

- Architecture: [overview](docs/architecture/overview.md) · [security](docs/architecture/security.md) ·
  [database](docs/architecture/database-schemas.md) · [messaging](docs/architecture/messaging-standards.md) ·
  [API standards](docs/architecture/api-standards.md) · [decision records](docs/architecture/decisions/README.md)
- Development: [setup](docs/development/setup.md) · [environment](docs/development/environment.md)
- Operations: [production deployment](docs/operations/deployment.md) · [observability](docs/operations/observability.md)
