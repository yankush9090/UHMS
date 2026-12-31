# ADR-0001: FastAPI and Python for the backend

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

UHMS needs many small HTTP services with strict request validation, async I/O (PostgreSQL, Redis, RabbitMQ, HTTP) and generated API documentation.

## Decision

Services are written in Python 3.12 (pinned image `python:3.12.16-slim`) with FastAPI, Pydantic v2, SQLAlchemy 2.0 (asyncpg) and Alembic. A shared `backend/common` package provides the app factory, DB/Redis/RabbitMQ managers, logging and security primitives.

## Alternatives considered

- Django/DRF: richer batteries, but heavier, synchronous by default, ORM less suited to schema-per-service RLS control.
- Node.js/NestJS or Go: viable, but would split the team's skills from the existing Python/Pydantic stack.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Typed contracts and OpenAPI from the same models; one language across services; good async support.
- Python runtime overhead; shared code in `common` couples services at the library level (mitigated by keeping it technical, not business logic).

## Security implications

Pydantic validation at the edge of every service; fixed, pinned runtime and dependencies (ADR-0013); debug and stack traces never returned to clients.
