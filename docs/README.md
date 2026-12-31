# UHMS documentation index

| Area | Document | Contents |
|---|---|---|
| Architecture | [overview.md](architecture/overview.md) | System architecture, service responsibilities, diagrams, service layout, response envelopes |
| | [security.md](architecture/security.md) | Implemented security controls and known gaps |
| | [database-schemas.md](architecture/database-schemas.md) | Schema ownership, runtime/migration roles, RLS, pooling |
| | [messaging-standards.md](architecture/messaging-standards.md) | RabbitMQ topology, outbox/inbox, retry, DLQ |
| | [api-standards.md](architecture/api-standards.md) | Versioning, routing, errors, correlation IDs, gaps |
| | [frontend-integration.md](architecture/frontend-integration.md) | How the SPA talks to the gateway |
| | [authentication.md](architecture/authentication.md), [tenant.md](architecture/tenant.md), [authorization.md](architecture/authorization.md), [platform.md](architecture/platform.md) | Per-service design detail |
| | [decisions/](architecture/decisions/README.md) | Architecture Decision Records |
| Development | [setup.md](development/setup.md) | Prerequisites, local development, tests, CI, troubleshooting |
| | [environment.md](development/environment.md) | `.env` ownership, precedence, secrets, validation |
| Operations | [deployment.md](operations/deployment.md) | Production Compose, secrets, TLS, migrations, recovery |
| | [observability.md](operations/observability.md) | Metrics, health, Prometheus, Grafana, alerts |
| Requirements | [prd/](prd/PRD-03-Authorization.md) | Product requirement documents (PRD-03, PRD-04) |

Conventions: documents describe **implemented** behaviour. Anything planned is labelled *planned*; known gaps are
listed under "Limitations" in the relevant document.
