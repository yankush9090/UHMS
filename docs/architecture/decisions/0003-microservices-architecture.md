# ADR-0003: Microservices behind a stateless gateway

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

Hospital domains (identity, tenancy, authorization, platform administration, clinical modules) change at different rates and need different security isolation.

## Decision

Each domain is its own FastAPI service under `backend/services/<name>/` with its own database schema, migrations, roles and events. A stateless `gateway` is the only client entry; it authenticates, rate-limits, routes by path prefix and mints signed internal assertions. Services communicate by versioned HTTP or domain events.

## Alternatives considered

- Modular monolith: less operational cost; weaker enforced boundaries for security-critical domains.
- Per-service databases: stronger isolation, much higher operational cost; see ADR-0004.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Independent deploy, failure isolation, explicit contracts.
- More moving parts: distributed failure modes, eventual consistency, operational tooling (ADR-0010, ADR-0012).

## Security implications

The gateway strips client identity headers and blocks `/internal` routes; internal calls carry signed, audience-restricted identity. There is no service-to-service mTLS today (documented limitation in security.md).
