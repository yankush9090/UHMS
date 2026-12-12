# UHMS Development & Operations Guide

## 1. Prerequisites

- Python `3.11+` (recommended `3.12`)
- Docker Desktop / Docker Engine with Docker Compose v2
- Git

## 2. Environment Configuration

Copy `.env.example` to `.env` in the repository root and set strong credentials:

```bash
cp .env.example .env
```

Key environment variables:

| Variable | Description | Example |
|---|---|---|
| `APP_ENV` | `development`, `testing`, or `production` | `development` |
| `SERVICE_NAME` | Active service identifier | `base` |
| `CORS_ORIGINS` | Allowed frontend origins (CSV or JSON array) | `http://localhost:3000,http://localhost:5173` |
| `POSTGRES_HOST` / `POSTGRES_PORT` | PostgreSQL host and port | `localhost` / `5432` |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | PostgreSQL credentials and database | `uhms_user` / `...` / `uhms` |
| `POSTGRES_SCHEMA` | Owned PostgreSQL schema for the service | `base` |
| `REDIS_ENABLED` / `REDIS_HOST` / `REDIS_PASSWORD` | Redis toggle and connection | `true` / `localhost` |
| `RABBITMQ_ENABLED` / `RABBITMQ_HOST` / `RABBITMQ_USER` / `RABBITMQ_PASSWORD` | RabbitMQ toggle and connection | `true` / `localhost` |
| `LOG_LEVEL` / `LOG_FORMAT` | `DEBUG..CRITICAL` and `json` or `console` | `INFO` / `json` |

> **Production Safety:** Setting `APP_ENV=production` rejects `DEBUG=true`, weak/default database or RabbitMQ passwords, and wildcard `*` CORS origins with credentials enabled.

## 3. Running with Docker Compose

Build and start PostgreSQL, Redis, RabbitMQ, BASE service, and API Gateway:

```bash
docker compose up --build -d
```

Check container status and logs:

```bash
docker compose ps
docker compose logs -f base-service
```

Stop the stack (preserving persistent volumes):

```bash
docker compose down
```

Stop and wipe volumes (destructive):

```bash
docker compose down -v
```

## 4. Running Locally (Without Full App Container)

1. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # Linux/macOS:
   source .venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r backend/requirements-dev.txt
   ```
3. Start backing infrastructure via Docker if needed:
   ```bash
   docker compose up -d postgres redis rabbitmq
   ```
4. Set `PYTHONPATH=backend` (or run from `backend/`) and start the BASE service:
   ```bash
   uvicorn services.base.main:app --app-dir backend --reload --host 0.0.0.0 --port 8000
   ```
5. Start the API Gateway (optional, port `8080`):
   ```bash
   uvicorn gateway.main:app --app-dir backend --reload --host 0.0.0.0 --port 8080
   ```

## 5. Database Migration Commands (Alembic)

Run migrations from the repository root (ensure `.env` points to PostgreSQL):

```bash
# Upgrade to latest revision
alembic -c backend/services/base/alembic.ini upgrade head

# Check current revision
alembic -c backend/services/base/alembic.ini current

# Create a new revision for the base service
alembic -c backend/services/base/alembic.ini revision -m "describe_change"

# Roll back one revision
alembic -c backend/services/base/alembic.ini downgrade -1
```

## 6. Testing Commands (Pytest)

`pyproject.toml` configures `pythonpath = ["backend"]`, `asyncio_mode = "auto"`, and markers (`unit`, `integration`).

```bash
# Run fast isolated unit tests (no Docker/DB required)
pytest -m unit -v

# Run live infrastructure integration tests (requires running PostgreSQL, Redis, RabbitMQ)
pytest -m integration -v

# Run full test suite with coverage
pytest -v --cov=backend --cov-report=term-missing
```

## 7. Health Endpoints

- `GET /health/live` — Liveness probe (`200`, independent of external services)
- `GET /health/ready` — Readiness probe (`200` when required DB/brokers are healthy, `503` otherwise)
- `GET /health` — Aggregate service health summary
