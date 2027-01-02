# UHMS Development Guide

## 1. Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Docker Engine / Docker Desktop | Compose v2 (`docker compose`) | the supported way to run the full stack and the integration tests |
| Python | **3.12.16** (matches `backend/Dockerfile`; `pyproject.toml` allows 3.11+) | only needed to run backend code or tests directly on the host |
| Node.js | **20.x** (`frontend/.nvmrc`; `engines` in `package.json`) with npm ≥ 10 | frontend development |
| Git | any recent | |

Without a host Python you can still run everything through Docker (see sections 4 and 6).

## 2. Environment configuration

Configuration is split by owner; full rules, precedence and validation are in [environment.md](environment.md).

```bash
cp .env.example .env                    # root: Compose interpolation + shared infrastructure (ports, datastore credentials)
cp backend/.env.example backend/.env    # backend settings; replace every placeholder secret
cp frontend/.env.example frontend/.env  # optional: public VITE_* values only
```

> **Always pass both env files to Compose** (later file wins). Compose stops with
> `APP_ENV is not set - backend/.env was not loaded` if `backend/.env` is missing, instead of starting on defaults.
> Set it once per shell with `COMPOSE_ENV_FILES=.env,backend/.env` (PowerShell: `$env:COMPOSE_ENV_FILES=".env,backend/.env"`).

Production never reads `backend/.env`; it uses `.env.production` plus Docker secrets
([deployment.md](../operations/deployment.md)). `APP_ENV=production` rejects `DEBUG=true`, weak or default passwords
and wildcard CORS with credentials.

## 3. Run the full stack (development Compose)

```bash
docker compose --env-file .env --env-file backend/.env up --build -d
docker compose --env-file .env --env-file backend/.env ps
docker compose --env-file .env --env-file backend/.env logs -f gateway
docker compose --env-file .env --env-file backend/.env down        # keep volumes
docker compose --env-file .env --env-file backend/.env down -v     # DESTRUCTIVE: wipes database, Redis and RabbitMQ data
```

Start-up order is enforced: PostgreSQL/Redis/RabbitMQ healthy → `base-migrate` → `auth-migrate` → `tenant-migrate` →
`authorization-migrate` → `platform-migrate` (strictly one at a time) → services → gateway → frontend. A failed migration
stops everything that depends on it.

| URL | What |
|---|---|
| `http://localhost:5173` | frontend (Vite dev server) |
| `http://localhost:8080/api/v1/gateway/info` | gateway |
| `http://localhost:8000/health/ready`, `/docs` | BASE service (other services: ports 8001–8004, see root `.env`) |
| `http://localhost:15672` | RabbitMQ management UI |

## 4. Backend on the host (optional)

```bash
python -m venv .venv && source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -r backend/requirements-dev.txt -c backend/constraints-dev.txt
docker compose --env-file .env --env-file backend/.env up -d postgres redis rabbitmq
PYTHONPATH=backend uvicorn services.base.main:app --port 8000 --reload   # backend/.env is found relative to the package, from any directory
```

Run a different service by changing the module (`services.auth.main:app`, `gateway.main:app`, ...); each service needs
its own database role and keys from `backend/.env`.

## 5. Frontend

```bash
cd frontend
npm ci
npm run dev          # http://localhost:5173
npm run lint         # ESLint (flat config)
npm run typecheck    # tsc --noEmit
npm test             # Vitest
npm run build        # typecheck + production bundle
```

## 6. Tests

| Scope | Command | Needs |
|---|---|---|
| Unit tests (no infrastructure) | `pytest tests/unit -q` | host Python venv |
| Everything incl. integration, **isolated stack** | `bash scripts/test-integration.sh` (Windows PowerShell: `scripts\test-integration.ps1`) | Docker only |
| One file on the isolated stack | `bash scripts/test-integration.sh tests/integration/test_postgres.py -v` | Docker only |
| Frontend | `cd frontend && npm test` | Node 20 |

`docker-compose.test.yml` brings up its own PostgreSQL, Redis, RabbitMQ and a BASE service on private networks with
throw-away credentials from `.env.test.example`, runs pytest in a container, and always tears everything down (it never
touches the development stack or its volumes). Integration tests are marked `integration`; unit tests are not marked, so
use the path (`tests/unit`) rather than `-m unit`.

## 7. Database migrations

Each service has its own Alembic configuration. In the Compose stack migrations run automatically (section 3). Manually:

```bash
docker compose --env-file .env --env-file backend/.env run --rm auth-migrate                       # upgrade head
docker compose --env-file .env --env-file backend/.env run --rm --no-deps auth-migrate \
  alembic -c /app/services/auth/alembic.ini current
alembic -c backend/services/base/alembic.ini revision -m "describe_change"                         # host venv: new revision
```

Never edit an applied migration; add a new revision. Run `bash scripts/ci/check_migrations.sh` (disposable PostgreSQL)
to prove upgrade → downgrade → upgrade for every service. Details: [database-schemas.md](../architecture/database-schemas.md).

## 8. Other stacks

| Stack | Command | Doc |
|---|---|---|
| Production | `docker compose --env-file .env.production -f docker-compose.prod.yml up -d --build` | [deployment.md](../operations/deployment.md) |
| Monitoring (Prometheus + Grafana) | `docker compose --env-file .env --env-file backend/.env -f docker-compose.monitoring.yml up -d` | [observability.md](../operations/observability.md) |

## 9. Continuous integration and security scanning

`.github/workflows/`:

- **backend.yml** — ruff (blocking correctness rules; full ruleset informational), unit tests, isolated integration
  tests, migration upgrade/downgrade/upgrade, constraints-up-to-date check.
- **frontend.yml** — lint, typecheck, unit tests, production build (Node from `frontend/.nvmrc`).
- **docker.yml** — builds the backend and frontend image targets.
- **security.yml** — gitleaks secret scan, `pip-audit` of the pinned backend dependencies, `npm audit` (production,
  high severity).

Dependabot (`.github/dependabot.yml`) proposes weekly updates for pip, npm, Docker base images and GitHub Actions.
Backend pins live in `backend/constraints*.txt`; regenerate with `bash scripts/update_constraints.sh`
(`--upgrade` / `--upgrade-package X` to move versions deliberately) and review the diff.
`python scripts/check_env_isolation.py` verifies env-file ownership and per-service variable allow-lists; run it after
touching Compose `environment:` blocks or env templates.

## 10. Troubleshooting

| Symptom | Fix |
|---|---|
| `APP_ENV is not set - backend/.env was not loaded` | pass both `--env-file .env --env-file backend/.env` (create `backend/.env` first) |
| `required variable X is missing` | add it to the file named in the message (root `.env` or `backend/.env`) |
| A `*-migrate` container exits non-zero | `docker compose ... logs <service>-migrate`; fix and re-run; dependents wait |
| Port already in use | change the matching `*_PORT` in the root `.env` |
| Windows: shell scripts fail with `\r` errors | `.gitattributes` forces LF for `*.sh`; re-checkout the file |
| RabbitMQ restarts with `.erlang.cookie` permission errors on a fresh volume (Docker on Windows) | remove only the RabbitMQ volume and recreate; known Docker-for-Windows volume quirk |
| `503 *_DEPENDENCY_UNAVAILABLE` from the gateway | Redis is unreachable; security paths fail closed by design |
| Tests cannot find modules | run from the repo root; `pyproject.toml` sets `pythonpath = ["backend"]` |

## 11. Health endpoints

`GET /health/live` (process only, never queries dependencies), `GET /health/ready` (`200` when required dependencies and
background workers are healthy, `503` otherwise) and `GET /health` (aggregate) on every service.
