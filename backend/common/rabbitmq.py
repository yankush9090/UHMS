"""Reusable asynchronous RabbitMQ connection, reliable publishing, and DLQ consumer foundation."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import aio_pika
from aio_pika import DeliveryMode, ExchangeType, Message
from aio_pika.abc import (
    AbstractChannel,
    AbstractExchange,
    AbstractIncomingMessage,
    AbstractQueue,
    AbstractRobustConnection,
)
from aio_pika.exceptions import AMQPError
from pydantic import ValidationError

from common.logging import get_logger
from common.metrics import record_consumer_event
from config.config import BaseServiceSettings
from shared.events import MAX_DLQ_REPLAY_COUNT, MAX_RETRY_ATTEMPTS, EventEnvelope

logger = get_logger("uhms.rabbitmq")

_MAX_COUNTER_VALUE = 1_000_000


def parse_message_counter(
    headers: dict[str, Any] | None,
    key: str,
    *,
    default: int = 0,
    max_value: int = _MAX_COUNTER_VALUE,
) -> tuple[int, str | None]:
    """Strictly parse a non-negative integer header counter without crashing or allowing negative bypasses."""
    if not headers or key not in headers:
        return default, None
    raw = headers[key]
    if isinstance(raw, bool):
        return 0, f"invalid_header:{key}:bool"
    if isinstance(raw, int):
        if raw < 0 or raw > max_value:
            return 0, f"invalid_header:{key}:out_of_range"
        return raw, None
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned or not cleaned.isascii() or not cleaned.isdigit():
            return 0, f"invalid_header:{key}:non_integer"
        parsed = int(cleaned)
        if parsed > max_value:
            return 0, f"invalid_header:{key}:out_of_range"
        return parsed, None
    return 0, f"invalid_header:{key}:{type(raw).__name__}"


@dataclass(frozen=True)
class DlqReplayClaim:
    """Result of an atomic durable replay budget claim for a DLQ message identity."""

    allowed: bool
    next_replay_count: int
    reason: str | None = None


class DlqReplayTracker(Protocol):
    """Durable per-message DLQ replay tracking interface across crashes and replicas."""

    async def claim_replay_slot(
        self,
        *,
        queue_name: str,
        message_key: str,
        header_replay_count: int,
        replay_limit: int,
    ) -> DlqReplayClaim: ...

    async def mark_quarantined(
        self,
        *,
        queue_name: str,
        message_key: str,
        reason: str,
        min_replay_count: int,
    ) -> None: ...


def derive_dlq_message_key(raw_msg: Any) -> str:
    """Derive a deterministic, stable identity key for a DLQ message across redeliveries and retry cycles."""
    body_bytes = getattr(raw_msg, "body", None) or b""
    if isinstance(body_bytes, str):
        body_bytes = body_bytes.encode("utf-8")
    try:
        parsed = json.loads(body_bytes.decode("utf-8"))
        if isinstance(parsed, dict) and parsed.get("event_id"):
            event_id = str(parsed["event_id"]).strip()
            if event_id:
                return f"event:{event_id[:180]}"
    except Exception:
        pass
    msg_id = getattr(raw_msg, "message_id", None)
    if isinstance(msg_id, str) and msg_id.strip():
        return f"msgid:{msg_id.strip()[:180]}"
    return f"sha256:{hashlib.sha256(body_bytes).hexdigest()}"


class RabbitMQManager:
    """Manages RabbitMQ robust connections, exchanges, publishing, and DLQ-backed consumption."""

    def __init__(
        self,
        settings: BaseServiceSettings,
        *,
        replay_tracker: DlqReplayTracker | None = None,
    ) -> None:
        self._settings = settings
        self._replay_tracker = replay_tracker
        self._connection: AbstractRobustConnection | None = None
        self._channel: AbstractChannel | None = None
        self._exchange: AbstractExchange | None = None
        self._dlx_exchange: AbstractExchange | None = None
        self._replay_lock = asyncio.Lock()

    @property
    def enabled(self) -> bool:
        return self._settings.RABBITMQ_ENABLED

    async def connect(self) -> None:
        """Connect to RabbitMQ and declare foundation topic & dead-letter exchanges."""
        if not self.enabled or (self._connection is not None and not self._connection.is_closed):
            return
        ssl_context = self._settings.rabbitmq_ssl_context()
        tls_kwargs: dict[str, Any] = {"ssl_context": ssl_context} if ssl_context is not None else {}

        try:
            self._connection = await aio_pika.connect_robust(
                self._settings.rabbitmq_connection_url,
                timeout=self._settings.RABBITMQ_CONNECT_TIMEOUT,
                **tls_kwargs,
            )
            self._channel = await self._connection.channel(publisher_confirms=True)
            self._dlx_exchange = await self._channel.declare_exchange(
                self._settings.RABBITMQ_DLX_EXCHANGE,
                ExchangeType.TOPIC,
                durable=True,
            )
            self._exchange = await self._channel.declare_exchange(
                self._settings.RABBITMQ_EXCHANGE,
                ExchangeType.TOPIC,
                durable=True,
            )
            logger.info(
                "RabbitMQ connection and exchanges initialized",
                extra={
                    "exchange": self._settings.RABBITMQ_EXCHANGE,
                    "dlx_exchange": self._settings.RABBITMQ_DLX_EXCHANGE,
                },
            )
        except (AMQPError, OSError, TimeoutError) as exc:
            self._connection = None
            self._channel = None
            self._exchange = None
            self._dlx_exchange = None
            logger.warning(
                "RabbitMQ unavailable during startup; continuing gracefully",
                extra={"error_type": type(exc).__name__},
            )

    async def publish_event(
        self,
        envelope: EventEnvelope,
        *,
        routing_key: str | None = None,
    ) -> None:
        """Publish a persistent EventEnvelope with publisher confirmation."""
        if not self.enabled:
            raise RuntimeError("RabbitMQ is disabled in configuration.")
        if self._exchange is None:
            await self.connect()
        if self._exchange is None:
            raise ConnectionError("RabbitMQ broker is unavailable.")

        message = Message(
            body=envelope.model_dump_json().encode("utf-8"),
            content_type="application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            message_id=str(envelope.event_id),
            correlation_id=envelope.correlation_id,
            type=envelope.event_name,
            app_id=envelope.source_service,
        )
        target_key = routing_key or envelope.event_name
        await self._exchange.publish(message, routing_key=target_key, mandatory=False)
        logger.info(
            "Published event envelope",
            extra={"event_name": envelope.event_name, "event_id": str(envelope.event_id)},
        )

    async def declare_service_queue(
        self,
        queue_name: str,
        *,
        binding_keys: tuple[str, ...] = (),
        prefetch_count: int = 10,
    ) -> tuple[AbstractQueue, AbstractQueue]:
        """Declare a durable service queue and paired dead-letter queue (<queue>.dlq)."""
        if self._channel is None or self._exchange is None or self._dlx_exchange is None:
            await self.connect()
        if self._channel is None or self._exchange is None or self._dlx_exchange is None:
            raise ConnectionError("RabbitMQ broker is unavailable.")

        await self._channel.set_qos(prefetch_count=prefetch_count)
        dlq_name = f"{queue_name}.dlq"
        dlq = await self._channel.declare_queue(dlq_name, durable=True)
        await dlq.bind(self._dlx_exchange, routing_key=dlq_name)

        queue = await self._channel.declare_queue(
            queue_name,
            durable=True,
            arguments={
                "x-dead-letter-exchange": self._settings.RABBITMQ_DLX_EXCHANGE,
                "x-dead-letter-routing-key": dlq_name,
            },
        )
        for key in binding_keys:
            await queue.bind(self._exchange, routing_key=key)
        return queue, dlq

    async def _publish_quarantine_message(
        self,
        *,
        quarantine_name: str,
        raw_msg: AbstractIncomingMessage,
        quarantine_reason: str,
        existing_headers: dict[str, Any],
    ) -> None:
        """Publish an unreplayable or over-replayed message to durable `<queue>.dlq.quarantine` with confirms."""
        if self._channel is None or getattr(self._channel, "is_closed", False) is True:
            raise ConnectionError(f"RabbitMQ channel unavailable while quarantining to '{quarantine_name}'.")
        await self._channel.declare_queue(quarantine_name, durable=True)
        q_headers = {
            **existing_headers,
            "x-dlq-quarantined": True,
            "x-dlq-quarantine-reason": quarantine_reason,
            "x-dlq-quarantined-at": datetime.now(UTC).isoformat(),
        }
        q_msg = Message(
            body=raw_msg.body,
            content_type=raw_msg.content_type or "application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            message_id=raw_msg.message_id,
            correlation_id=raw_msg.correlation_id,
            type=raw_msg.type,
            headers=q_headers,
        )
        if self._dlx_exchange is not None:
            try:
                await self._dlx_exchange.publish(q_msg, routing_key=quarantine_name)
                return
            except (AMQPError, OSError, TimeoutError):
                pass
        await self._channel.default_exchange.publish(q_msg, routing_key=quarantine_name)

    async def _dead_letter_message(
        self,
        message: AbstractIncomingMessage,
        *,
        retry_queue_name: str | None,
        reason: str,
        error_type: str,
        attempts: int,
        correlation_id: str | None = None,
        event_type: str | None = None,
    ) -> None:
        """Route a failed message to `<queue>.dlq` with diagnostic headers, preserving recoverability on DLX outage."""
        if retry_queue_name:
            dlq_name = f"{retry_queue_name}.dlq"
            prev_headers = dict(message.headers or {})
            prev_total, total_err = parse_message_counter(prev_headers, "x-dlq-total-attempts")
            total_attempts = prev_total + max(1, attempts)
            headers = {
                **prev_headers,
                "x-dlq-reason": reason,
                "x-dlq-error-type": error_type,
                "x-dlq-attempts": max(1, attempts),
                "x-dlq-total-attempts": total_attempts,
                "x-dlq-failed-at": datetime.now(UTC).isoformat(),
                "x-dlq-source-queue": retry_queue_name,
                "x-dlq-original-routing-key": message.routing_key or retry_queue_name,
            }
            if total_err is not None:
                headers["x-dlq-tampered-header"] = total_err
            dlq_message = Message(
                body=message.body,
                content_type=message.content_type or "application/json",
                delivery_mode=DeliveryMode.PERSISTENT,
                message_id=message.message_id,
                correlation_id=correlation_id or message.correlation_id,
                type=event_type or message.type,
                headers=headers,
            )
            if self._dlx_exchange is not None:
                try:
                    await self._dlx_exchange.publish(dlq_message, routing_key=dlq_name)
                    await message.ack()
                    return
                except (AMQPError, OSError, TimeoutError) as exc:
                    logger.warning(
                        "DLX exchange publish failed; attempting direct DLQ queue fallback",
                        extra={"dlq_name": dlq_name, "error_type": type(exc).__name__},
                    )

            # Fallback 1: Direct default_exchange publish onto durable `<queue>.dlq` preserving x-dlq-* metadata
            if self._channel is not None and getattr(self._channel, "is_closed", False) is not True:
                try:
                    await self._channel.declare_queue(dlq_name, durable=True)
                    await self._channel.default_exchange.publish(dlq_message, routing_key=dlq_name)
                    await message.ack()
                    return
                except Exception as direct_exc:
                    logger.error(
                        "Direct DLQ fallback failed; requeuing message to prevent silent loss",
                        extra={"dlq_name": dlq_name, "error_type": type(direct_exc).__name__},
                    )
                    await message.nack(requeue=True)
                    raise ConnectionError(f"Failed to dead-letter message to '{dlq_name}'.") from direct_exc

            await message.nack(requeue=True)
            raise ConnectionError(f"DLX exchange and broker channel unavailable for '{dlq_name}'.")

        await message.nack(requeue=False)

    async def replay_dlq(
        self,
        queue_name: str,
        *,
        max_messages: int = 100,
        reset_retry_count: bool = True,
        max_replay_count: int | None = None,
        allow_malformed: bool = False,
    ) -> dict[str, int]:
        """Serialize and safely replay messages from `<queue_name>.dlq` with replay caps and quarantine."""
        cleaned_queue = queue_name.strip()
        if not cleaned_queue or cleaned_queue.endswith((".dlq", ".quarantine")):
            raise ValueError(f"Invalid source queue name for DLQ replay: '{queue_name}'.")
        if not self.enabled:
            raise RuntimeError("RabbitMQ is disabled in configuration.")

        replay_limit = (
            max_replay_count
            if max_replay_count is not None
            else getattr(self._settings, "RABBITMQ_MAX_DLQ_REPLAYS", MAX_DLQ_REPLAY_COUNT)
        )
        bounded_max = max(1, min(int(max_messages), 500))

        async with self._replay_lock:
            if self._channel is None or self._exchange is None or self._dlx_exchange is None:
                await self.connect()
            if self._channel is None:
                raise ConnectionError("RabbitMQ broker is unavailable.")

            dlq_name = f"{cleaned_queue}.dlq"
            quarantine_name = f"{cleaned_queue}.dlq.quarantine"
            dlq = await self._channel.declare_queue(dlq_name, durable=True)
            q_dlx_args = {
                "x-dead-letter-exchange": self._settings.RABBITMQ_DLX_EXCHANGE,
                "x-dead-letter-routing-key": dlq_name,
            }
            quarantine_q = await self._channel.declare_queue(quarantine_name, durable=True)
            if self._dlx_exchange is not None:
                await quarantine_q.bind(self._dlx_exchange, routing_key=quarantine_name)
            await self._channel.declare_queue(cleaned_queue, durable=True, arguments=q_dlx_args)

            replayed = 0
            quarantined = 0
            failed = 0
            for _ in range(bounded_max):
                dlq_msg = await dlq.get(timeout=2.0, no_ack=False, fail=False)
                if dlq_msg is None:
                    break
                msg_settled = False
                try:
                    headers = dict(dlq_msg.headers or {})
                    dlq_reason = str(headers.get("x-dlq-reason") or "")
                    current_replay_count, replay_err = parse_message_counter(headers, "x-dlq-replay-count")
                    _, retry_err = parse_message_counter(headers, "x-retry-count")
                    _, total_err = parse_message_counter(headers, "x-dlq-total-attempts")

                    if dlq_reason == "malformed_payload" and not allow_malformed:
                        await self._publish_quarantine_message(
                            quarantine_name=quarantine_name,
                            raw_msg=dlq_msg,
                            quarantine_reason="malformed_payload_unreplayable",
                            existing_headers=headers,
                        )
                        await dlq_msg.ack()
                        msg_settled = True
                        quarantined += 1
                        continue

                    invalid_counter_err = replay_err or retry_err or total_err
                    if invalid_counter_err is not None:
                        await self._publish_quarantine_message(
                            quarantine_name=quarantine_name,
                            raw_msg=dlq_msg,
                            quarantine_reason=invalid_counter_err,
                            existing_headers=headers,
                        )
                        await dlq_msg.ack()
                        msg_settled = True
                        quarantined += 1
                        continue

                    message_key = derive_dlq_message_key(dlq_msg)
                    if current_replay_count >= replay_limit:
                        if self._replay_tracker is not None:
                            await self._replay_tracker.mark_quarantined(
                                queue_name=cleaned_queue,
                                message_key=message_key,
                                reason="max_replays_exceeded",
                                min_replay_count=current_replay_count,
                            )
                        await self._publish_quarantine_message(
                            quarantine_name=quarantine_name,
                            raw_msg=dlq_msg,
                            quarantine_reason="max_replays_exceeded",
                            existing_headers=headers,
                        )
                        await dlq_msg.ack()
                        msg_settled = True
                        quarantined += 1
                        continue

                    if self._replay_tracker is not None:
                        claim = await self._replay_tracker.claim_replay_slot(
                            queue_name=cleaned_queue,
                            message_key=message_key,
                            header_replay_count=current_replay_count,
                            replay_limit=replay_limit,
                        )
                        if not claim.allowed:
                            await self._publish_quarantine_message(
                                quarantine_name=quarantine_name,
                                raw_msg=dlq_msg,
                                quarantine_reason=claim.reason or "max_replays_exceeded",
                                existing_headers=headers,
                            )
                            await dlq_msg.ack()
                            msg_settled = True
                            quarantined += 1
                            continue
                        next_replay_count = claim.next_replay_count
                    else:
                        next_replay_count = current_replay_count + 1

                    headers["x-dlq-replay-count"] = next_replay_count
                    headers["x-dlq-replayed-at"] = datetime.now(UTC).isoformat()
                    if reset_retry_count:
                        headers["x-retry-count"] = 0
                    replayed_msg = Message(
                        body=dlq_msg.body,
                        content_type=dlq_msg.content_type or "application/json",
                        delivery_mode=DeliveryMode.PERSISTENT,
                        message_id=dlq_msg.message_id,
                        correlation_id=dlq_msg.correlation_id,
                        type=dlq_msg.type,
                        headers=headers,
                    )
                    await self._channel.default_exchange.publish(replayed_msg, routing_key=cleaned_queue)
                    await dlq_msg.ack()
                    msg_settled = True
                    replayed += 1
                except asyncio.CancelledError:
                    if not msg_settled:
                        try:
                            await dlq_msg.nack(requeue=True)
                        except Exception:
                            pass
                    raise
                except Exception as exc:
                    failed += 1
                    logger.error(
                        "DLQ replay failed for message; retaining in DLQ",
                        extra={"dlq_name": dlq_name, "error_type": type(exc).__name__},
                    )
                    if not msg_settled:
                        await dlq_msg.nack(requeue=True)
                    break
            return {"replayed": replayed, "quarantined": quarantined, "failed": failed}

    async def handle_incoming_message(
        self,
        message: AbstractIncomingMessage,
        handler: Callable[[EventEnvelope], Awaitable[None]],
        *,
        max_retries: int = MAX_RETRY_ATTEMPTS,
        retry_queue_name: str | None = None,
    ) -> None:
        """Process a single delivery with validation, manual ack, and DLQ routing on failure."""
        try:
            raw = json.loads(message.body.decode("utf-8"))
            envelope = EventEnvelope.model_validate(raw)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
            logger.error(
                "Malformed event payload routed to DLQ",
                extra={"error_type": type(exc).__name__},
            )
            await self._dead_letter_message(
                message,
                retry_queue_name=retry_queue_name,
                reason="malformed_payload",
                error_type=type(exc).__name__,
                attempts=1,
            )
            return

        headers_map = dict(message.headers or {})
        replay_limit = getattr(self._settings, "RABBITMQ_MAX_DLQ_REPLAYS", MAX_DLQ_REPLAY_COUNT)
        current_replay_count, replay_err = parse_message_counter(headers_map, "x-dlq-replay-count")
        retry_count, retry_err = parse_message_counter(headers_map, "x-retry-count")
        invalid_counter_err = replay_err or retry_err
        if invalid_counter_err is not None or current_replay_count > replay_limit:
            quarantine_reason = invalid_counter_err or "max_replays_exceeded"
            logger.error(
                "Message failed replay/retry counter validation; quarantining",
                extra={"queue_name": retry_queue_name, "reason": quarantine_reason},
            )
            if retry_queue_name:
                try:
                    await self._publish_quarantine_message(
                        quarantine_name=f"{retry_queue_name}.dlq.quarantine",
                        raw_msg=message,
                        quarantine_reason=quarantine_reason,
                        existing_headers=headers_map,
                    )
                    await message.ack()
                except Exception as exc:
                    await message.nack(requeue=True)
                    raise ConnectionError(f"Failed to quarantine invalid message: {type(exc).__name__}") from exc
            else:
                await message.nack(requeue=False)
            return
        handler_started = time.perf_counter()
        try:
            await handler(envelope)
            await message.ack()
            record_consumer_event(
                self._settings.SERVICE_NAME, success=True, duration_seconds=time.perf_counter() - handler_started
            )
        except Exception as exc:
            record_consumer_event(
                self._settings.SERVICE_NAME, success=False, duration_seconds=time.perf_counter() - handler_started
            )
            if retry_count + 1 >= max_retries:
                logger.error(
                    "Event processing exceeded retry limit; routing to DLQ",
                    extra={
                        "event_id": str(envelope.event_id),
                        "event_name": envelope.event_name,
                        "error_type": type(exc).__name__,
                    },
                )
                await self._dead_letter_message(
                    message,
                    retry_queue_name=retry_queue_name,
                    reason="max_retries_exceeded",
                    error_type=type(exc).__name__,
                    attempts=retry_count + 1,
                    correlation_id=envelope.correlation_id,
                    event_type=envelope.event_name,
                )
            else:
                logger.warning(
                    "Event processing failed; requeuing for retry",
                    extra={
                        "event_id": str(envelope.event_id),
                        "retry_attempt": retry_count + 1,
                        "error_type": type(exc).__name__,
                    },
                )
                if self._channel is not None and (retry_queue_name or self._exchange is not None):
                    republished = Message(
                        body=message.body,
                        content_type=message.content_type or "application/json",
                        delivery_mode=DeliveryMode.PERSISTENT,
                        message_id=message.message_id,
                        correlation_id=envelope.correlation_id,
                        type=envelope.event_name,
                        headers={**(message.headers or {}), "x-retry-count": retry_count + 1},
                    )
                    if retry_queue_name:
                        await self._channel.default_exchange.publish(
                            republished,
                            routing_key=retry_queue_name,
                        )
                    elif self._exchange is not None:
                        await self._exchange.publish(
                            republished,
                            routing_key=message.routing_key or envelope.event_name,
                        )
                    await message.ack()
                else:
                    await message.nack(requeue=False)

    async def close(self) -> None:
        """Close RabbitMQ channel and connection cleanly."""
        if self._channel is not None and not self._channel.is_closed:
            await self._channel.close()
        if self._connection is not None and not self._connection.is_closed:
            await self._connection.close()
        self._exchange = None
        self._dlx_exchange = None
        self._channel = None
        self._connection = None
        logger.info("RabbitMQ connection closed")

    async def health_check(self) -> dict[str, Any]:
        """Verify RabbitMQ connectivity for readiness checks."""
        if not self.enabled:
            return {"status": "disabled", "required": False, "detail": "RabbitMQ disabled."}

        start = time.perf_counter()
        try:
            if self._connection is None or self._connection.is_closed:
                await self.connect()
            is_open = self._connection is not None and not self._connection.is_closed
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            if is_open:
                return {"status": "healthy", "required": True, "latency_ms": latency_ms}
        except (AMQPError, OSError, TimeoutError) as exc:
            logger.warning("RabbitMQ health check failed", extra={"error_type": type(exc).__name__})

        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "status": "unhealthy",
            "required": True,
            "latency_ms": latency_ms,
            "detail": "RabbitMQ connection check failed.",
        }
