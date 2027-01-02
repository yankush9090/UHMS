# RabbitMQ Messaging, Retry & Dead-Letter Queue Standards

## 1. Topology & Exchanges

All asynchronous domain events publish to a durable topic exchange:

- **Primary Exchange:** `uhms.events` (`type=topic`, `durable=True`)
- **Dead-Letter Exchange (DLX):** `uhms.events.dlx` (`type=topic`, `durable=True`)

Publishers use `RabbitMQManager.publish_event()` with `publisher_confirms=True` and `DeliveryMode.PERSISTENT`.

## 2. Event Naming Convention

Every event name must match:

```text
<domain>.<entity>.<action>.v<major>
```

- Lowercase letters, digits, and underscores only per segment.
- Examples: `platform.base.heartbeat.v1`, `patient.record.registered.v1`, `billing.invoice.paid.v1`.
- Enforced at runtime by `shared.events.validate_event_name()`.

## 3. Standard Message Envelope (`EventEnvelope`)

```json
{
  "event_id": "e1b8f0d8-...",
  "event_name": "platform.base.heartbeat.v1",
  "event_version": 1,
  "source_service": "base",
  "correlation_id": "7d9c2a44-...",
  "causation_id": null,
  "timestamp": "2026-12-12T12:00:00Z",
  "tenant_id": null,
  "payload": {}
}
```

`event_version` is an integer (the legacy string form `"v1"` is still accepted on input). `tenant_id` is optional and is
never a metric label. Payloads must not contain PHI unless the event is explicitly encrypted (for example the
AES-256-GCM encrypted password-reset delivery payload).

## 4. Topology

- Exchanges: `uhms.events` (topic, durable) and `uhms.events.dlx` (topic, durable), declared by every
  `RabbitMQManager.connect()`.
- Each consuming service declares a durable work queue through `declare_service_queue(queue, binding_keys=...)`:
  `authorization.domain_events`, `tenant.auth_events`, `platform.domain_events`. The queue is dead-lettered to
  `uhms.events.dlx` with routing key `<queue>.dlq`, bound to the durable `<queue>.dlq`.
- Quarantine: `<queue>.dlq.quarantine` holds messages that must not be replayed again (see section 7).
- Routing keys are the event names; consumers bind to explicit names, never `#`.

## 5. Transactional outbox

1. The service writes the domain change **and** an `<schema>.outbox_events` row in one SQL transaction
   (`OutboxEventMixin`: `event_id` unique, `routing_key`, `correlation_id`, `causation_id`, `tenant_id`, `payload`,
   `status` pending/published/failed, `attempts`, `next_attempt_at`).
2. A background relay (`_outbox_relay_loop` in each service's `main.py`) calls `relay_outbox_batch()`: it claims pending
   rows with `SELECT ... FOR UPDATE SKIP LOCKED`, publishes with **publisher confirms** (`DeliveryMode.PERSISTENT`) and marks
   them published.
3. On a publish failure `attempts` is incremented and `next_attempt_at` is pushed back by the stepped backoff
   `RETRY_BACKOFF_SECONDS = (5, 30, 120)`; after `MAX_RETRY_ATTEMPTS = 3` the row becomes `failed` (alert
   `OutboxEventsFailed`) and needs operator action.
4. Delivery is **at least once**. Duplicates are possible after a crash between the confirm and the status update, so
   consumers must be idempotent.

## 6. Consumers, inbox and acknowledgement

- **Inbox / idempotency:** consumers record handled `event_id` values in `<schema>.processed_events`
  (`ProcessedEventMixin`) in the same transaction as their effects; a redelivered event is a no-op. Ordering-sensitive
  consumers (authorization) also enforce monotonic `source_version`/timestamp and use advisory locks.
- **Manual acknowledgement:** `handle_incoming_message()` acknowledges only after the handler succeeded.
- **Retries:** on a handler error the message is republished to its own work queue with header `x-retry-count + 1` and the
  original is acknowledged. This retry is **immediate (no delay queue)**; the stepped backoff above applies only to the
  outbox relay. When `x-retry-count + 1 >= 3` the message is dead-lettered with reason `max_retries_exceeded`.
- **Malformed payloads** (not JSON / not a valid envelope) are dead-lettered immediately (`malformed_payload`).
- **Correlation:** `correlation_id` is copied from the originating request into the outbox row and the message; consumers
  log it. `causation_id` links an event to the event that caused it.
- Error logs must never include payloads; they are redacted by `common.logging.redact_sensitive_data()`.

## 7. Dead-letter queues and replay

`<queue>.dlq` is inspected and replayed by operators through the replay endpoints of the authorization and platform services (queue
allow-list, replay budget `RABBITMQ_MAX_DLQ_REPLAYS`, durable ledger `dlq_replay_states`). Messages that exceed the
budget or carry invalid counters move to `<queue>.dlq.quarantine`; there is no self-service recovery API for quarantined
messages. Exactly-once across PostgreSQL and RabbitMQ is deliberately **not** claimed
(see the crash-window note in [authorization.md](authorization.md)).

## 8. Observability and limitations

Counters `uhms_outbox_events_total`, `uhms_consumer_events_total` and per-queue backlog (including `*.dlq`) are
available when monitoring is enabled ([observability.md](../operations/observability.md)). Limitations: no delayed
retry queue, no schema registry for event payloads, no event-version negotiation beyond the `.v<major>` name, and the
replay tooling exists only in the authorization and platform services.
