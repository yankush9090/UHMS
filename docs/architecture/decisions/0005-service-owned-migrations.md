# ADR-0005: Service-owned Alembic migrations, run sequentially

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

Schemas are owned by services, so schema changes must be owned and versioned per service. Role/privilege DDL on shared objects (schema `public`) cannot run concurrently.

## Decision

Every service has its own `alembic.ini`, `migrations/` and version table inside its own schema. Applied migrations are never edited; changes use new revisions (for example `0002_base_runtime_role`). A one-shot `*-migrate` container per service runs in a fixed chain (base → auth → tenant → authorization → platform) with `service_completed_successfully` dependencies in development and production; serving containers run no migrations.

## Alternatives considered

- One global migration tree: simple ordering, destroys service ownership.
- Migrations at application start: races between replicas and needs admin rights at runtime.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Clear ownership, safe ordering, failed migration blocks dependents. CI runs upgrade → downgrade → upgrade.
- Total start-up time is the sum of migrations; cross-service schema changes need coordination.

## Security implications

Migration jobs alone hold the administrator credential and set `PROCESS_ROLE=migrate`, which can never launch a serving app. Runtime roles are created by migrations with least privilege.
