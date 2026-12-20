"""Foundation routes for the UHMS API Gateway."""

from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel

from common.logging import get_correlation_id
from gateway.config import GatewaySettings
from shared.schemas import ApiResponse, success_response

router = APIRouter(prefix="/gateway", tags=["Gateway"])


class GatewayInfo(BaseModel):
    """Gateway metadata and registered upstream base route."""

    service: str
    version: str
    environment: str
    upstreams: dict[str, str]


@router.get("/info", response_model=ApiResponse[GatewayInfo], summary="Gateway metadata")
async def gateway_info(request: Request) -> ApiResponse[GatewayInfo]:
    """Return gateway status and registered service upstreams."""
    settings: GatewaySettings = request.app.state.settings
    payload = GatewayInfo(
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
        environment=settings.APP_ENV.value,
        upstreams={"base": settings.BASE_SERVICE_URL},
    )
    return success_response(
        payload,
        message="Gateway metadata retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )
