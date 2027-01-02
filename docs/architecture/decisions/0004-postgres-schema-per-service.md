# ADR-0004: One PostgreSQL database with service-owned schemas

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

Services need data isolation but the project is early and operating many database servers is disproportionate.

## Decision

One PostgreSQL instance and database; each service owns exactly one schema and connects with its own roles. No cross-service writes and no cross-schema foreign keys; other services' ids are stored as plain UUIDs.

## Alternatives considered

- Database per service: strongest isolation and independent scaling; much higher cost and complexity now.
- Shared schema with table prefixes: no privilege boundary.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Privilege-enforced boundaries at low cost; one backup/restore unit; can split a schema into its own server later.
- Single failure domain and shared resource limits; noisy-neighbour risk; no tested backup procedure in this repository.

## Security implications

Boundaries are enforced by grants, not convention (ADR-0005, ADR-0006). The administrator login is used only by migration jobs.
