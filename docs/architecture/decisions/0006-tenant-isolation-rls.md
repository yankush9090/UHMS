# ADR-0006: Tenant isolation with row-level security

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

A multi-hospital SaaS must prevent one hospital (and branch) from reading another's data even if application code has a bug.

## Decision

Tenant-scoped tables carry `tenant_id`/`branch_id`, with composite foreign keys and `FORCE ROW LEVEL SECURITY`. The tenant is passed as transaction-local settings (`set_config(..., true)`). Roles are `NOBYPASSRLS`; separate runtime and internal roles apply different policies.

## Alternatives considered

- Application-level filtering only: one missed filter leaks data.
- Database per tenant: strongest isolation, heavy operations for many hospitals.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Defence in depth below the application; pooled connections are safe because context is transaction-local.
- Every query path must set context; internal/worker paths need their own role and careful policies; policy changes need migrations.

## Security implications

This is a primary control. RLS complements, and does not replace, PDP authorization (ADR-0007).
