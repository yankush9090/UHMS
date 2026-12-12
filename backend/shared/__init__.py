"""Shared cross-service schemas and event contracts."""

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
    "error_response",
    "success_response",
    "validate_event_name",
]
