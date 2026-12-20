"""Reusable infrastructure modules for UHMS microservices."""

from common.app import create_service_app
from common.database import DatabaseManager, create_schema_base
from common.exceptions import (
    AccountLockedException,
    ConfigurationException,
    ConflictException,
    DatabaseException,
    ExternalServiceException,
    ForbiddenException,
    InvalidCredentialsException,
    NotFoundException,
    RateLimitedException,
    ServiceUnavailableException,
    UHMSException,
    UnauthenticatedException,
    ValidationException,
    register_exception_handlers,
)
from common.health import create_health_router
from common.logging import (
    CorrelationIdMiddleware,
    configure_logging,
    get_correlation_id,
    get_logger,
    redact_sensitive_data,
)
from common.models import TimestampMixin, UUIDPrimaryKeyMixin
from common.outbox import (
    OutboxEventMixin,
    OutboxStatus,
    ProcessedEventMixin,
    build_outbox_record,
    relay_outbox_batch,
)
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager

__all__ = [
    "AccountLockedException",
    "ConfigurationException",
    "ConflictException",
    "CorrelationIdMiddleware",
    "DatabaseException",
    "DatabaseManager",
    "ExternalServiceException",
    "ForbiddenException",
    "InvalidCredentialsException",
    "NotFoundException",
    "OutboxEventMixin",
    "OutboxStatus",
    "ProcessedEventMixin",
    "RabbitMQManager",
    "RateLimitedException",
    "RedisManager",
    "ServiceUnavailableException",
    "TimestampMixin",
    "UHMSException",
    "UUIDPrimaryKeyMixin",
    "UnauthenticatedException",
    "ValidationException",
    "build_outbox_record",
    "configure_logging",
    "create_health_router",
    "create_schema_base",
    "create_service_app",
    "get_correlation_id",
    "get_logger",
    "redact_sensitive_data",
    "register_exception_handlers",
    "relay_outbox_batch",
]
