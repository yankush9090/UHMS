# ADR-0008: Redis and RabbitMQ responsibilities

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

The system needs fast shared ephemeral state and reliable asynchronous integration, without making either the source of truth.

## Decision

Redis: session revocation markers, tenant-context gates, rate-limit counters, authorization snapshot caches, single-use assertion ids. RabbitMQ: domain events on the topic exchange `uhms.events` with a dead-letter exchange. PostgreSQL remains authoritative; Redis can be rebuilt; events are published only from the outbox.

## Alternatives considered

- PostgreSQL for everything: simpler, but adds hot-path load and polling.
- Kafka: stronger log semantics, much heavier to operate for the current scale.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Fast checks and decoupled services.
- Two more datastores to secure and monitor; security paths depend on Redis availability by design.

## Security implications

Security-relevant Redis use fails closed (503). Both brokers require passwords in production and verified TLS when `DATASTORE_TLS_REQUIRED` is set (ADR-0012).
