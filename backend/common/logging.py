"""Structured logging, correlation ID tracking, and PII/secret redaction."""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from shared.context import get_actor_context

CORRELATION_ID_HEADER = "X-Correlation-ID"
REDACTED_VALUE = "***REDACTED***"

correlation_id_ctx: ContextVar[str | None] = ContextVar("correlation_id", default=None)
service_name_ctx: ContextVar[str] = ContextVar("service_name", default="uhms")

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "passwd",
        "secret",
        "otpauth_uri",
        "totp_secret",
        "mfa_secret",
        "encrypted_secret",
        "recovery_code",
        "recovery_codes",
        "token",
        "access_token",
        "refresh_token",
        "reset_token",
        "reset_url",
        "id_token",
        "authorization",
        "x-service-authorization",
        "x-actor-assertion",
        "api_key",
        "apikey",
        "private_key",
        "signing_key",
        "encryption_key",
        "ciphertext",
        "ssn",
        "national_id",
        "dob",
        "date_of_birth",
        "diagnosis",
        "prescription",
        "medical_record",
        "clinical_notes",
        "patient_name",
        "mrn",
        "phone",
        "phone_number",
        "email",
    }
)

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_URL_CREDENTIALS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:)([^@\s]+)(@)")

_STANDARD_RECORD_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)


def get_correlation_id() -> str | None:
    """Return the active request correlation ID from context."""
    return correlation_id_ctx.get()


def scrub_text(text: str) -> str:
    """Redact credentials and bearer tokens from free-form log strings."""
    cleaned = _BEARER_RE.sub(rf"\1{REDACTED_VALUE}", text)
    return _URL_CREDENTIALS_RE.sub(rf"\1{REDACTED_VALUE}\3", cleaned)


def redact_sensitive_data(value: Any) -> Any:
    """Recursively mask sensitive keys and credential patterns in structured data."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_lower = str(key).strip().lower()
            if key_lower in _SENSITIVE_KEYS or any(
                marker in key_lower for marker in ("password", "secret", "token", "api_key")
            ):
                sanitized[key] = REDACTED_VALUE
            else:
                sanitized[key] = redact_sensitive_data(item)
        return sanitized
    if isinstance(value, list):
        return [redact_sensitive_data(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_sensitive_data(item) for item in value)
    if isinstance(value, str):
        return scrub_text(value)
    return value


def _build_log_payload(record: logging.LogRecord) -> dict[str, Any]:
    """Extract normalized, redacted log fields from a LogRecord."""
    actor = get_actor_context()
    payload: dict[str, Any] = {
        "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
        "level": record.levelname,
        "service": getattr(record, "service", service_name_ctx.get()),
        "correlation_id": getattr(record, "correlation_id", get_correlation_id()),
        "logger": record.name,
        "message": scrub_text(record.getMessage()),
    }
    if actor is not None:
        payload["actor_type"] = actor.actor_type
        if actor.user_id is not None:
            payload["user_id"] = str(actor.user_id)
        if actor.tenant_id is not None:
            payload["tenant_id"] = str(actor.tenant_id)
    raw_extra = {
        key: val
        for key, val in record.__dict__.items()
        if key not in _STANDARD_RECORD_ATTRS and key not in {"service", "correlation_id"}
    }
    extra = redact_sensitive_data(raw_extra)
    if extra:
        payload["extra"] = extra
    if record.exc_info:
        formatter = logging.Formatter()
        payload["exception"] = scrub_text(formatter.formatException(record.exc_info))
    return payload


class StructuredJsonFormatter(logging.Formatter):
    """JSON formatter emitting consistent, sanitized log lines."""

    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(_build_log_payload(record), default=str)


class ConsoleFormatter(logging.Formatter):
    """Human-readable formatter for local development."""

    def format(self, record: logging.LogRecord) -> str:
        payload = _build_log_payload(record)
        corr = payload["correlation_id"] or "-"
        base = (
            f"{payload['timestamp']} | {payload['level']:<8} | "
            f"{payload['service']} | {corr} | {payload['logger']} | {payload['message']}"
        )
        if "extra" in payload:
            base += f" | {json.dumps(payload['extra'], default=str)}"
        if "exception" in payload:
            base += f"\n{payload['exception']}"
        return base


def configure_logging(service_name: str, level: str = "INFO", log_format: str = "json") -> None:
    """Configure root logging with service identification and redaction."""
    service_name_ctx.set(service_name)
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    formatter: logging.Formatter = (
        StructuredJsonFormatter() if log_format == "json" else ConsoleFormatter()
    )

    handler = logging.StreamHandler()
    handler.setFormatter(formatter)

    root_logger.handlers.clear()
    root_logger.addHandler(handler)

    for noisy_logger in ("uvicorn.access", "aio_pika", "aiormq"):
        logging.getLogger(noisy_logger).setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Return a standard module logger."""
    return logging.getLogger(name)


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    """Bind a correlation ID per request and emit sanitized HTTP access logs."""

    def __init__(self, app: Any, *, service_name: str) -> None:
        super().__init__(app)
        self._service_name = service_name
        self._logger = get_logger("uhms.http")

    async def dispatch(self, request: Request, call_next: Callable[[Request], Any]) -> Response:
        incoming_id = request.headers.get(CORRELATION_ID_HEADER, "").strip()
        correlation_id = incoming_id or str(uuid4())

        corr_token = correlation_id_ctx.set(correlation_id)
        svc_token = service_name_ctx.set(self._service_name)
        request.state.correlation_id = correlation_id

        start = time.perf_counter()
        try:
            response: Response = await call_next(request)
        except Exception:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            self._logger.error(
                "Unhandled error during HTTP request",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "duration_ms": duration_ms,
                },
            )
            raise
        else:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            response.headers[CORRELATION_ID_HEADER] = correlation_id
            self._logger.info(
                "HTTP request completed",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                },
            )
            return response
        finally:
            correlation_id_ctx.reset(corr_token)
            service_name_ctx.reset(svc_token)
