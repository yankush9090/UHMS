"""Standard event naming and message envelope conventions for RabbitMQ."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator

DEFAULT_EXCHANGE = "uhms.events"
DEFAULT_DLX_EXCHANGE = "uhms.events.dlx"
MAX_RETRY_ATTEMPTS = 3
MAX_DLQ_REPLAY_COUNT = 3
RETRY_BACKOFF_SECONDS = (5, 30, 120)

# Convention: <domain>.<entity>.<action>.v<major>
_EVENT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\.v[1-9][0-9]*$")


def validate_event_name(event_name: str) -> str:
    """Validate event names against '<domain>.<entity>.<action>.v<major>'."""
    cleaned = event_name.strip()
    if not _EVENT_NAME_RE.match(cleaned):
        raise ValueError(
            "Invalid event_name. Expected format '<domain>.<entity>.<action>.v<major>' "
            "(e.g., 'platform.base.heartbeat.v1')."
        )
    return cleaned


class EventEnvelope(BaseModel):
    """Standard asynchronous message envelope published across UHMS services."""

    event_id: UUID = Field(default_factory=uuid4)
    event_name: str
    event_version: int = Field(default=1, ge=1)
    source_service: str = Field(min_length=1)
    correlation_id: str | None = None
    causation_id: UUID | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    tenant_id: UUID | str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_name")
    @classmethod
    def _check_event_name(cls, value: str) -> str:
        return validate_event_name(value)

    @field_validator("event_version", mode="before")
    @classmethod
    def _normalize_event_version(cls, value: Any) -> int:
        if isinstance(value, str) and value.lower().startswith("v"):
            return int(value[1:])
        return int(value)
