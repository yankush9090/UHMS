"""Standardized exceptions and FastAPI exception handlers."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

from common.logging import get_correlation_id, get_logger
from shared.schemas import error_response

logger = get_logger("uhms.exceptions")


class UHMSException(Exception):
    """Base application exception carrying structured HTTP error metadata."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
        error_code: str = "INTERNAL_ERROR",
        details: Any | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.details = details


class ValidationException(UHMSException):
    """Raised for domain or input validation errors."""

    def __init__(
        self,
        message: str = "Validation failed.",
        *,
        status_code: int = status.HTTP_422_UNPROCESSABLE_ENTITY,
        error_code: str = "VALIDATION_ERROR",
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status_code,
            error_code=error_code,
            details=details,
        )


class UnauthenticatedException(UHMSException):
    """Raised when caller credentials are missing, expired, or invalid."""

    def __init__(
        self,
        message: str = "Authentication is required.",
        *,
        error_code: str = "UNAUTHENTICATED",
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code=error_code,
            details=details,
        )


class InvalidCredentialsException(UHMSException):
    """Raised when login credentials are invalid."""

    def __init__(
        self,
        message: str = "Invalid credentials.",
        *,
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="INVALID_CREDENTIALS",
            details=details,
        )


class ForbiddenException(UHMSException):
    """Raised when an authenticated caller lacks permission for an operation."""

    def __init__(
        self,
        message: str = "Operation not permitted.",
        *,
        error_code: str = "FORBIDDEN",
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_403_FORBIDDEN,
            error_code=error_code,
            details=details,
        )


class NotFoundException(UHMSException):
    """Raised when a requested resource cannot be found."""

    def __init__(
        self,
        message: str = "Resource not found.",
        details: Any | None = None,
        *,
        error_code: str = "NOT_FOUND",
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_404_NOT_FOUND,
            error_code=error_code,
            details=details,
        )


class ConflictException(UHMSException):
    """Raised when an operation conflicts with existing state."""

    def __init__(
        self,
        message: str = "Resource conflict.",
        *,
        error_code: str = "CONFLICT",
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_409_CONFLICT,
            error_code=error_code,
            details=details,
        )


class AccountLockedException(UHMSException):
    """Raised when an account is temporarily locked due to failed attempts."""

    def __init__(
        self,
        message: str = "Account is temporarily locked. Please try again later.",
        *,
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_423_LOCKED,
            error_code="ACCOUNT_LOCKED",
            details=details,
        )


class RateLimitedException(UHMSException):
    """Raised when a caller exceeds configured rate limits."""

    def __init__(
        self,
        message: str = "Too many requests. Please try again later.",
        *,
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            error_code="RATE_LIMITED",
            details=details,
        )


class DatabaseException(UHMSException):
    """Raised on database connectivity or persistence failures."""

    def __init__(
        self,
        message: str = "Database operation failed.",
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            error_code="DATABASE_ERROR",
            details=details,
        )


class ServiceUnavailableException(UHMSException):
    """Raised when a required security or runtime dependency is unavailable (fail closed)."""

    def __init__(
        self,
        message: str = "Required security dependency is unavailable.",
        *,
        error_code: str = "AUTH_DEPENDENCY_UNAVAILABLE",
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            error_code=error_code,
            details=details,
        )


class ExternalServiceException(UHMSException):
    """Raised when a downstream or backing service fails."""

    def __init__(
        self,
        message: str = "External service unavailable.",
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_502_BAD_GATEWAY,
            error_code="EXTERNAL_SERVICE_ERROR",
            details=details,
        )


class ConfigurationException(UHMSException):
    """Raised when required service configuration is invalid or missing."""

    def __init__(
        self,
        message: str = "Invalid service configuration.",
        details: Any | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="CONFIGURATION_ERROR",
            details=details,
        )


def _error_json_response(
    *,
    request: Request,
    status_code: int,
    error_code: str,
    message: str,
    service_name: str,
    service_version: str,
    details: Any | None = None,
) -> JSONResponse:
    correlation_id = getattr(request.state, "correlation_id", None) or get_correlation_id()
    payload = error_response(
        code=error_code,
        message=message,
        details=details,
        correlation_id=correlation_id,
        service=service_name,
        version=service_version,
    )
    response = JSONResponse(status_code=status_code, content=payload.model_dump(mode="json"))
    if correlation_id:
        response.headers["X-Correlation-ID"] = correlation_id
    return response


def register_exception_handlers(
    app: FastAPI,
    *,
    service_name: str,
    service_version: str,
) -> None:
    """Register unified exception handlers with zero stack trace leakage."""

    @app.exception_handler(UHMSException)
    async def _handle_uhms_exception(request: Request, exc: UHMSException) -> JSONResponse:
        logger.warning(
            "Handled UHMS exception",
            extra={"error_code": exc.error_code, "status_code": exc.status_code},
        )
        return _error_json_response(
            request=request,
            status_code=exc.status_code,
            error_code=exc.error_code,
            message=exc.message,
            details=exc.details,
            service_name=service_name,
            service_version=service_version,
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_errors = [
            {
                "field": ".".join(str(part) for part in err.get("loc", ())),
                "message": err.get("msg", "Invalid value"),
                "type": err.get("type", "value_error"),
            }
            for err in exc.errors()
        ]
        return _error_json_response(
            request=request,
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            error_code="VALIDATION_ERROR",
            message="Request validation failed.",
            details=sanitized_errors,
            service_name=service_name,
            service_version=service_version,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        return _error_json_response(
            request=request,
            status_code=exc.status_code,
            error_code=f"HTTP_{exc.status_code}",
            message=str(exc.detail) if exc.detail else "HTTP error occurred.",
            service_name=service_name,
            service_version=service_version,
        )

    @app.exception_handler(SQLAlchemyError)
    async def _handle_sqlalchemy_error(request: Request, exc: SQLAlchemyError) -> JSONResponse:
        logger.error("Database exception caught", exc_info=exc)
        return _error_json_response(
            request=request,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            error_code="DATABASE_ERROR",
            message="A database error occurred. Please try again later.",
            service_name=service_name,
            service_version=service_version,
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected_exception(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled server exception", exc_info=exc)
        return _error_json_response(
            request=request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="INTERNAL_SERVER_ERROR",
            message="An unexpected internal error occurred.",
            service_name=service_name,
            service_version=service_version,
        )
