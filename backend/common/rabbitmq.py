"""Reusable asynchronous RabbitMQ connection and reliable publishing foundation."""

from __future__ import annotations

import time
from typing import Any

import aio_pika
from aio_pika import DeliveryMode, ExchangeType, Message
from aio_pika.abc import AbstractChannel, AbstractExchange, AbstractRobustConnection
from aio_pika.exceptions import AMQPError

from common.logging import get_logger
from config.config import BaseServiceSettings
from shared.events import EventEnvelope

logger = get_logger("uhms.rabbitmq")


class RabbitMQManager:
    """Manages RabbitMQ robust connections, exchanges, and event publishing."""

    def __init__(self, settings: BaseServiceSettings) -> None:
        self._settings = settings
        self._connection: AbstractRobustConnection | None = None
        self._channel: AbstractChannel | None = None
        self._exchange: AbstractExchange | None = None

    @property
    def enabled(self) -> bool:
        return self._settings.RABBITMQ_ENABLED

    async def connect(self) -> None:
        """Connect to RabbitMQ and declare foundation topic & dead-letter exchanges."""
        if not self.enabled or (self._connection is not None and not self._connection.is_closed):
            return

        try:
            self._connection = await aio_pika.connect_robust(
                self._settings.rabbitmq_connection_url,
                timeout=self._settings.RABBITMQ_CONNECT_TIMEOUT,
            )
            self._channel = await self._connection.channel(publisher_confirms=True)
            await self._channel.declare_exchange(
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

    async def close(self) -> None:
        """Close RabbitMQ channel and connection cleanly."""
        if self._channel is not None and not self._channel.is_closed:
            await self._channel.close()
        if self._connection is not None and not self._connection.is_closed:
            await self._connection.close()
        self._exchange = None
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
