"""Versioned foundation routes for the BASE service."""

from __future__ import annotations

from fastapi import APIRouter, Request

from common.logging import get_correlation_id
from config.config import BaseServiceSettings
from services.base.schemas import PingData, ServiceInfo
from shared.schemas import ApiResponse, success_response

router = APIRouter(tags=["Foundation"])


@router.get("/info", response_model=ApiResponse[ServiceInfo], summary="Service metadata")
async def get_service_info(request: Request) -> ApiResponse[ServiceInfo]:
    """Return non-sensitive service identification and versioning metadata."""
    settings: BaseServiceSettings = request.app.state.settings
    info = ServiceInfo(
        name=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
        environment=settings.APP_ENV.value,
        api_version="v1",
    )
    return success_response(
        info,
        message="Service metadata retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@router.get("/ping", response_model=ApiResponse[PingData], summary="Foundation ping")
async def ping(request: Request) -> ApiResponse[PingData]:
    """Simple versioned endpoint demonstrating standard API response envelopes."""
    settings: BaseServiceSettings = request.app.state.settings
    return success_response(
        PingData(service=settings.SERVICE_NAME, schema_name=settings.POSTGRES_SCHEMA),
        message="pong",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )
