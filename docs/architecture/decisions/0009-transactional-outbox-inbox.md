# ADR-0009: Transactional outbox and idempotent inbox

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

Writing to PostgreSQL and publishing to RabbitMQ cannot be one atomic operation; losing or duplicating security-relevant events (for example revocations) is unacceptable.

## Decision

Services insert an `outbox_events` row in the same transaction as the change. A relay claims rows with `FOR UPDATE SKIP LOCKED`, publishes with publisher confirms and retries with stepped backoff before marking rows failed. Consumers record `event_id` in `processed_events` and ack manually; failures are retried then dead-lettered with a replay ledger.

## Alternatives considered

- Publish after commit: loses events on a crash.
- Distributed transactions (2PC): not supported by the stack and fragile.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ At-least-once delivery without dual-write loss; consumers are replay safe.
- Duplicates are possible, so idempotency is mandatory; consumer retry is immediate, not delayed; no exactly-once claim.

## Security implications

Event payloads carry no PHI unless encrypted; consumers verify ordering/versions before applying security state; replay is allow-listed and budgeted.
