"""Shared cross-service schemas, context contracts, and event contracts."""

from shared.context import (
    ActorContext,
    ActorType,
    actor_context_ctx,
    get_actor_context,
    reset_actor_context,
    set_actor_context,
)
from shared.events import (
    DEFAULT_DLX_EXCHANGE,
    DEFAULT_EXCHANGE,
    MAX_RETRY_ATTEMPTS,
    RETRY_BACKOFF_SECONDS,
    EventEnvelope,
    validate_event_name,
)
from shared.schemas import (
    ApiResponse,
    ErrorDetail,
    HealthDependencyStatus,
    HealthResponse,
    PaginatedMeta,
    PaginationParams,
    ResponseMeta,
    ServiceInfo,
    error_response,
    success_response,
)

__all__ = [
    "ActorContext",
    "ActorType",
    "ApiResponse",
    "DEFAULT_DLX_EXCHANGE",
    "DEFAULT_EXCHANGE",
    "ErrorDetail",
    "EventEnvelope",
    "HealthDependencyStatus",
    "HealthResponse",
    "MAX_RETRY_ATTEMPTS",
    "PaginatedMeta",
    "PaginationParams",
    "RETRY_BACKOFF_SECONDS",
    "ResponseMeta",
    "ServiceInfo",
    "actor_context_ctx",
    "error_response",
    "get_actor_context",
    "reset_actor_context",
    "set_actor_context",
    "success_response",
    "validate_event_name",
]
