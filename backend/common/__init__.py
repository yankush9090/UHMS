"""Reusable infrastructure modules for UHMS microservices."""

from common.app import create_service_app
from common.database import DatabaseManager, create_schema_base
from common.exceptions import (
    ConfigurationException,
    ConflictException,
    DatabaseException,
    ExternalServiceException,
    NotFoundException,
    UHMSException,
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
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager

__all__ = [
    "ConfigurationException",
    "ConflictException",
    "CorrelationIdMiddleware",
    "DatabaseException",
    "DatabaseManager",
    "ExternalServiceException",
    "NotFoundException",
    "RabbitMQManager",
    "RedisManager",
    "UHMSException",
    "ValidationException",
    "configure_logging",
    "create_health_router",
    "create_schema_base",
    "create_service_app",
    "get_correlation_id",
    "get_logger",
    "redact_sensitive_data",
    "register_exception_handlers",
]
