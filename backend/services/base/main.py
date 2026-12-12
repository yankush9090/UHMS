"""FastAPI application entrypoint for the UHMS BASE service."""

from __future__ import annotations

from fastapi import FastAPI

from common.app import create_service_app
from common.database import DatabaseManager
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from config.config import BaseServiceSettings
from services.base.config import get_base_settings
from services.base.routes import router as base_router


def create_base_app(settings: BaseServiceSettings | None = None) -> FastAPI:
    """Build and wire the BASE FastAPI application with all foundation dependencies."""
    cfg = settings or get_base_settings()
    db_manager = DatabaseManager(cfg)
    redis_manager = RedisManager(cfg)
    rabbitmq_manager = RabbitMQManager(cfg)

    return create_service_app(
        cfg,
        routers=[base_router],
        db_manager=db_manager,
        redis_manager=redis_manager,
        rabbitmq_manager=rabbitmq_manager,
    )


app = create_base_app()
