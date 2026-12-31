"""Transactional outbox and consumer idempotency foundations."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Integer, JSON, String, select
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from common.logging import get_logger
from common.metrics import record_outbox_batch
from common.rabbitmq import RabbitMQManager
from shared.events import (
    MAX_RETRY_ATTEMPTS,
    RETRY_BACKOFF_SECONDS,
    EventEnvelope,
    validate_event_name,
)

logger = get_logger("uhms.outbox")


class OutboxStatus(StrEnum):
    """Lifecycle states of an outbox event row."""

    PENDING = "pending"
    PUBLISHED = "published"
    FAILED = "failed"


class OutboxEventMixin:
    """Abstract SQLAlchemy mixin for service-owned transactional outbox tables."""

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    event_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), unique=True, nullable=False, default=uuid4, index=True
    )
    event_name: Mapped[str] = mapped_column(String(128), nullable=False)
    event_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    routing_key: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    causation_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    tenant_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=OutboxStatus.PENDING.value, index=True
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        index=True,
    )
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class ProcessedEventMixin:
    """Abstract SQLAlchemy mixin for atomic consumer idempotency tracking."""

    event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    event_name: Mapped[str] = mapped_column(String(128), nullable=False)
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


def build_outbox_record(
    outbox_model: type[Any],
    *,
    event_name: str,
    payload: dict[str, Any],
    correlation_id: str | None = None,
    causation_id: UUID | None = None,
    tenant_id: UUID | None = None,
    event_version: int = 1,
    routing_key: str | None = None,
) -> Any:
    """Create an outbox ORM record validated against UHMS event naming conventions."""
    validated_name = validate_event_name(event_name)
    now = datetime.now(UTC)
    return outbox_model(
        event_id=uuid4(),
        event_name=validated_name,
        event_version=event_version,
        routing_key=routing_key or validated_name,
        correlation_id=correlation_id,
        causation_id=causation_id,
        tenant_id=tenant_id,
        payload=payload,
        status=OutboxStatus.PENDING.value,
        attempts=0,
        next_attempt_at=now,
        created_at=now,
    )


async def relay_outbox_batch(
    session: AsyncSession,
    outbox_model: type[Any],
    rabbitmq_manager: RabbitMQManager,
    *,
    source_service: str,
    batch_size: int = 50,
    max_attempts: int = MAX_RETRY_ATTEMPTS,
) -> dict[str, int]:
    """Claim pending outbox events via SKIP LOCKED and publish with confirmation."""
    now = datetime.now(UTC)
    stmt = (
        select(outbox_model)
        .where(
            outbox_model.status == OutboxStatus.PENDING.value,
            outbox_model.next_attempt_at <= now,
        )
        .order_by(outbox_model.created_at.asc())
        .limit(batch_size)
        .with_for_update(skip_locked=True)
    )
    rows = list((await session.scalars(stmt)).all())

    published_count = 0
    retried_count = 0
    failed_count = 0

    for row in rows:
        envelope = EventEnvelope(
            event_id=row.event_id,
            event_name=row.event_name,
            event_version=row.event_version,
            source_service=source_service,
            correlation_id=row.correlation_id,
            causation_id=row.causation_id,
            timestamp=row.created_at,
            tenant_id=row.tenant_id,
            payload=row.payload,
        )
        try:
            await rabbitmq_manager.publish_event(envelope, routing_key=row.routing_key)
            row.status = OutboxStatus.PUBLISHED.value
            row.published_at = datetime.now(UTC)
            row.last_error = None
            published_count += 1
        except Exception as exc:
            row.attempts += 1
            row.last_error = type(exc).__name__
            if row.attempts >= max_attempts:
                row.status = OutboxStatus.FAILED.value
                failed_count += 1
                logger.error(
                    "Outbox event permanently failed",
                    extra={"event_id": str(row.event_id), "event_name": row.event_name},
                )
            else:
                backoff_idx = min(row.attempts - 1, len(RETRY_BACKOFF_SECONDS) - 1)
                row.next_attempt_at = datetime.now(UTC) + timedelta(
                    seconds=RETRY_BACKOFF_SECONDS[backoff_idx]
                )
                retried_count += 1
                logger.warning(
                    "Outbox event publish deferred for retry",
                    extra={
                        "event_id": str(row.event_id),
                        "attempts": row.attempts,
                        "error_type": type(exc).__name__,
                    },
                )

    await session.flush()
    result = {"published": published_count, "retried": retried_count, "failed": failed_count}
    record_outbox_batch(source_service, result)
    return result
