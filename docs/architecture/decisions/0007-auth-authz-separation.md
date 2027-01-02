# ADR-0007: Separate authentication and authorization services

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

Who someone is changes rarely and is globally scoped; what they may do is tenant-specific, auditable and evolves with policy.

## Decision

`auth` proves identity (Argon2id, EdDSA tokens, JWKS, sessions, MFA). `authorization` is the policy decision point (RBAC + ABAC, separation of duties, break-glass, decision log) with deny-overrides evaluation. Services act as policy enforcement points using signed actor assertions. `tenant` issues tenant-context tokens with a separate key pair.

## Alternatives considered

- A single identity-and-access service: fewer calls, one blast radius for both concerns.
- External IdP/OPA: considered viable; not adopted so far (no paid or external dependency).

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Independent evolution and audit of policy; per-tenant rollout (`authz_enforcement_mode`).
- Extra network hop; consistency between Redis caches and PostgreSQL needs version fencing (implemented).

## Security implications

Tokens are audience-restricted; service keys are bound to a service and purpose; Redis outages fail closed. A temporary bootstrap-owner guard remains until the rollout completes.
