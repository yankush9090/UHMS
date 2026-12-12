"""Standard API response envelopes, error schemas, and shared DTOs."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class ResponseMeta(BaseModel):
    """Metadata attached to standard API responses."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    service: str
    version: str


class ErrorDetail(BaseModel):
    """Standardized error payload returned to API consumers."""

    code: str
    message: str
    details: Any | None = None


class ApiResponse(BaseModel, Generic[T]):
    """Unified JSON response envelope used by all UHMS endpoints."""

    success: bool = True
    message: str = "OK"
    data: T | None = None
    error: ErrorDetail | None = None
    correlation_id: str | None = None
    meta: ResponseMeta | None = None


class PaginationParams(BaseModel):
    """Reusable pagination query parameters."""

    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)


class PaginatedMeta(BaseModel):
    """Pagination metadata for collection responses."""

    page: int
    page_size: int
    total_items: int
    total_pages: int


class ServiceInfo(BaseModel):
    """Service identification metadata."""

    name: str
    version: str
    environment: str
    api_version: str = "v1"


class HealthDependencyStatus(BaseModel):
    """Health status for an individual backing service."""

    status: str
    required: bool = True
    latency_ms: float | None = None
    detail: str | None = None


class HealthResponse(BaseModel):
    """Standard health check payload."""

    status: str
    service: str
    version: str
    environment: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    dependencies: dict[str, HealthDependencyStatus] = Field(default_factory=dict)


def success_response(
    data: T | None = None,
    *,
    message: str = "OK",
    correlation_id: str | None = None,
    service: str | None = None,
    version: str | None = None,
) -> ApiResponse[T]:
    """Construct a standard success envelope."""
    meta = ResponseMeta(service=service, version=version) if service and version else None
    return ApiResponse[T](
        success=True,
        message=message,
        data=data,
        error=None,
        correlation_id=correlation_id,
        meta=meta,
    )


def error_response(
    *,
    code: str,
    message: str,
    details: Any | None = None,
    correlation_id: str | None = None,
    service: str | None = None,
    version: str | None = None,
) -> ApiResponse[None]:
    """Construct a standard error envelope."""
    meta = ResponseMeta(service=service, version=version) if service and version else None
    return ApiResponse[None](
        success=False,
        message=message,
        data=None,
        error=ErrorDetail(code=code, message=message, details=details),
        correlation_id=correlation_id,
        meta=meta,
    )
