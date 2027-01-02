# ADR-0011: Production Docker architecture

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

Development Compose (bind mounts, published ports, dev defaults) is unsuitable for production.

## Decision

`docker-compose.prod.yml` is standalone: multi-stage non-root images, read-only root filesystem, dropped capabilities, no source mounts, fixed proxy trust, loopback-bound gateway. Datastores are external endpoints; `docker-compose.prod.infra.yml` optionally adds bundled datastores for local/test only. Migrations are separate one-shot jobs.

## Alternatives considered

- Kubernetes/Helm: better scheduling and secrets, higher operational requirement; may follow.
- Single override file on the dev stack: easy to leak dev defaults into production.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Reproducible, small attack surface, secure defaults.
- Operators provide TLS termination, datastores, backups and orchestration beyond a single Docker host.

## Security implications

Hardening is declarative and testable (unit tests parse the Compose files). Serving containers never receive the admin DB credential.
