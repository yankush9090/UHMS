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
  "event_version": "v1",
  "source_service": "base",
  "correlation_id": "7d9c2a44-...",
  "timestamp": "2026-12-12T12:00:00Z",
  "tenant_id": null,
  "payload": {}
}
```

## 4. Acknowledgement, Retry & Dead-Letter Queue (DLQ) Standards

When future service branches add consumers:

1. **Manual Acknowledgements:** Consumers must set `auto_ack=False` (`no_ack=False`). Messages are `ack`ed only after idempotent persistence/processing succeeds.
2. **Idempotency:** Consumers must handle duplicate delivery safely using `event_id`.
3. **Bounded Retries:** Transient failures retry up to `MAX_RETRY_ATTEMPTS` (`3`) using exponential/stepped backoff (`RETRY_BACKOFF_SECONDS = (5, 30, 120)`) via delayed retry queues or headers (`x-retry-count`).
4. **Dead-Letter Routing:** Messages exceeding `MAX_RETRY_ATTEMPTS` or failing permanently with malformed payloads must be `nack(requeue=False)` so RabbitMQ routes them to `uhms.events.dlx` and into a service-specific `<queue>.dlq` for operator inspection and replay.
5. **No PHI in Logs:** Consumer error logs must redact sensitive fields using `common.logging.redact_sensitive_data()`.
