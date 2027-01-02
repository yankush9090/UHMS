# Architecture Decision Records

Each record documents a decision as it is **currently implemented**. They were written after the fact (2026-12-31) from the
repository, so the *Alternatives considered* sections are reconstructions and no record claims formal approval that is
not evidenced in the repository. Update an ADR (or add a superseding one) when the decision changes; do not rewrite
history silently.

| ADR | Title |
|---|---|
| [0001](0001-fastapi-python-backend.md) | FastAPI and Python for the backend |
| [0002](0002-react-typescript-frontend.md) | React and TypeScript single-page frontend |
| [0003](0003-microservices-architecture.md) | Microservices behind a stateless gateway |
| [0004](0004-postgres-schema-per-service.md) | One PostgreSQL database with service-owned schemas |
| [0005](0005-service-owned-migrations.md) | Service-owned Alembic migrations, run sequentially |
| [0006](0006-tenant-isolation-rls.md) | Tenant isolation with row-level security |
| [0007](0007-auth-authz-separation.md) | Separate authentication and authorization services |
| [0008](0008-redis-rabbitmq-roles.md) | Redis and RabbitMQ responsibilities |
| [0009](0009-transactional-outbox-inbox.md) | Transactional outbox and idempotent inbox |
| [0010](0010-environment-secret-isolation.md) | Environment and secret isolation |
| [0011](0011-production-docker-architecture.md) | Production Docker architecture |
| [0012](0012-datastore-tls.md) | TLS requirements for datastores |
| [0013](0013-dependency-pinning.md) | Dependency pinning and supply-chain checks |
| [0014](0014-frontend-nginx-serving.md) | Frontend production serving through nginx |

Template: Status · Date · Context · Decision · Alternatives considered · Consequences · Security implications.
