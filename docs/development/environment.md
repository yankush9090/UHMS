# Environment configuration

Three independent files, each with one owner. Templates are committed; the real files are git-ignored.

| File | Owner / purpose | Read by | Contains |
|---|---|---|---|
| `.env` (root) | Docker Compose interpolation + shared infrastructure | `docker compose` only | PostgreSQL/Redis/RabbitMQ admin credentials and ports, host port mappings (`*_SERVICE_PORT`, `GATEWAY_PORT`, `FRONTEND_PORT`) |
| `backend/.env` | Backend application configuration (development) | backend settings loader (`backend/config/config.py`); Compose as an interpolation source | service settings, per-service DB roles, signing/encryption keys, tuning |
| `frontend/.env` | Public browser configuration | Vite | `VITE_*` only (shipped to every browser: never a secret) |

Setup:

```bash
cp .env.example .env
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env     # optional
```

`POSTGRES_USER/PASSWORD/DB/PORT`, `REDIS_PASSWORD/PORT` and `RABBITMQ_USER/PASSWORD/VHOST/PORT` also appear in `backend/.env`
so host-run backend processes can connect. They must be equal in both files (checked by the validation script).
Nothing else is duplicated.

## Precedence (highest first)

Backend settings (`BaseServiceSettings`):

1. explicit constructor arguments (tests)
2. process environment variables
3. `backend/.env` (or the file named by `UHMS_ENV_FILE`; it must exist if set). Located relative to the backend package, **never the current directory**; a root `.env` is ignored.
4. mounted secret files (`UHMS_SECRETS_DIR`)
5. field defaults. Required fields (`POSTGRES_USER/PASSWORD/DB`) have none.

Production (`APP_ENV=production`): layer 3 is removed entirely; only 1, 2, 4, 5 apply. `APP_ENV=production` appearing only in a dotenv file is a startup error. Production uses `docker-compose.prod.yml` and Docker secrets and never depends on `backend/.env`.

Compose: `--env-file` files in order (later wins), then shell environment overrides file values. Containers receive **only** the names listed in each service's `environment:` block; no `env_file:` is used.

## Running

```bash
# Docker Compose (development) - both files are needed
docker compose --env-file .env --env-file backend/.env up --build -d
# once per shell instead of flags:  COMPOSE_ENV_FILES=.env,backend/.env   (PowerShell: $env:COMPOSE_ENV_FILES=".env,backend/.env")

# Backend on the host (infrastructure from Compose), from any directory
PYTHONPATH=backend uvicorn services.base.main:app --port 8000
```

Plain `docker compose up` without `backend/.env` fails immediately (`APP_ENV is not set - backend/.env was not loaded`) rather than starting on defaults. A missing/invalid backend setting raises `ConfigurationError` listing variable names (never values).

## Validation

```bash
python scripts/check_env_isolation.py              # real files + resolved compose config
python scripts/check_env_isolation.py --templates  # committed templates only (CI)
python scripts/check_env_isolation.py --list       # also print every variable each service receives
```

It checks file ownership (no backend variable in the root file, no `VITE_*` in backend, only `VITE_*` in frontend, mirrors equal, no `APP_ENV=production` in `backend/.env`) and per-service allowlists (private keys, DB passwords and service-prefixed variables reach only their owner; gateway/frontend hold no DB credentials).

## Optional: monitoring variables

| Variable | File | Purpose |
|---|---|---|
| `METRICS_ENABLED`, `METRICS_BEARER_TOKEN` | `backend/.env` (production: secret file `METRICS_BEARER_TOKEN`) | enables the token-protected `GET /metrics`; enabled without a ≥ 24-character token the service refuses to start |
| `GRAFANA_ADMIN_USER`, `GRAFANA_ADMIN_PASSWORD`, `PROMETHEUS_PORT`, `GRAFANA_PORT` | root `.env` | used only by `docker-compose.monitoring.yml`; the password has no default |

See [observability.md](../operations/observability.md).
