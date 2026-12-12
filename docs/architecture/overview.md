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
