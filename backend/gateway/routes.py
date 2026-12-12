"""Foundation routes and async HTTP proxy forwarding for the UHMS API Gateway."""

from __future__ import annotations

import httpx
from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel

from common.exceptions import ExternalServiceException, UHMSException, ValidationException
from common.logging import CORRELATION_ID_HEADER, get_correlation_id, get_logger
from gateway.config import GatewaySettings
from shared.schemas import ApiResponse, success_response

logger = get_logger("uhms.gateway")

router = APIRouter(tags=["Gateway"])

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)

_PROXY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]


class GatewayInfo(BaseModel):
    """Gateway metadata and registered upstream base route."""

    service: str
    version: str
    environment: str
    upstreams: dict[str, str]


def _extract_connection_tokens(headers: httpx.Headers | dict[str, str]) -> set[str]:
    """Parse header names listed in the Connection header per RFC 7230 Section 6.1."""
    raw = headers.get("connection", "")
    return {token.strip().lower() for token in raw.split(",") if token.strip()}


def _filter_request_headers(request: Request, correlation_id: str | None) -> dict[str, str]:
    """Strip hop-by-hop headers and attach correlation ID for upstream forwarding."""
    connection_tokens = _extract_connection_tokens(request.headers)
    blocked = _HOP_BY_HOP_HEADERS | connection_tokens | {CORRELATION_ID_HEADER.lower()}

    forwarded: dict[str, str] = {}
    for key, value in request.headers.items():
        if key.lower() not in blocked:
            forwarded[key] = value

    if correlation_id:
        forwarded[CORRELATION_ID_HEADER] = correlation_id
    return forwarded


def _filter_response_headers(
    upstream_headers: httpx.Headers,
    correlation_id: str | None,
) -> dict[str, str]:
    """Strip hop-by-hop and decoded-encoding response headers, preserving correlation ID."""
    connection_tokens = _extract_connection_tokens(upstream_headers)
    blocked = _HOP_BY_HOP_HEADERS | connection_tokens | {"content-encoding", CORRELATION_ID_HEADER.lower()}

    filtered: dict[str, str] = {}
    for key, value in upstream_headers.items():
        if key.lower() not in blocked:
            filtered[key] = value

    if correlation_id:
        filtered[CORRELATION_ID_HEADER] = correlation_id
    return filtered


def _resolve_upstream(path: str, settings: GatewaySettings) -> tuple[str, str, str]:
    """Resolve service name, upstream base URL, and target path from an API v1 relative path."""
    cleaned = path.lstrip("/")
    if not cleaned or ".." in cleaned.split("/"):
        raise ValidationException("Invalid upstream request path.")

    # Future services can map route prefixes (e.g. 'auth', 'patients') to dedicated URLs.
    target_path = f"{settings.API_V1_PREFIX}/{cleaned}"
    return "base", settings.BASE_SERVICE_URL, target_path


async def _get_http_client(request: Request, base_url: str, timeout_s: float) -> httpx.AsyncClient:
    """Return the shared app-scoped AsyncClient, lazily creating one if needed."""
    client: httpx.AsyncClient | None = getattr(request.app.state, "http_client", None)
    if client is None:
        client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(timeout_s),
            follow_redirects=False,
        )
        request.app.state.http_client = client
        request.app.state.owns_http_client = True
    return client


@router.get("/gateway/info", response_model=ApiResponse[GatewayInfo], summary="Gateway metadata")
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


@router.api_route(
    "/{path:path}",
    methods=_PROXY_METHODS,
    include_in_schema=False,
)
async def proxy_api_request(path: str, request: Request) -> Response:
    """Forward API v1 requests asynchronously to the resolved upstream microservice."""
    settings: GatewaySettings = request.app.state.settings
    service_name, base_url, target_path = _resolve_upstream(path, settings)

    # Prevent gateway self-routing loops on unmatched /gateway/* subpaths.
    if path.lstrip("/").startswith("gateway"):
        raise UHMSException(
            "Gateway endpoint not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="NOT_FOUND",
        )

    correlation_id = getattr(request.state, "correlation_id", None) or get_correlation_id()
    headers = _filter_request_headers(request, correlation_id)
    body = await request.body()
    client = await _get_http_client(
        request,
        base_url=base_url,
        timeout_s=settings.GATEWAY_UPSTREAM_TIMEOUT_SECONDS,
    )

    target_url = f"{base_url}{target_path}"
    try:
        upstream_response = await client.request(
            method=request.method,
            url=target_url,
            params=request.query_params,
            headers=headers,
            content=body if body else None,
        )
    except httpx.TimeoutException as exc:
        logger.warning(
            "Upstream service request timed out",
            extra={"upstream": service_name, "error_type": type(exc).__name__},
        )
        raise UHMSException(
            "Upstream service timed out.",
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            error_code="UPSTREAM_TIMEOUT",
        ) from exc
    except httpx.RequestError as exc:
        logger.warning(
            "Upstream service unavailable",
            extra={"upstream": service_name, "error_type": type(exc).__name__},
        )
        raise ExternalServiceException("Upstream service is unavailable.") from exc

    response_headers = _filter_response_headers(upstream_response.headers, correlation_id)
    return Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
        headers=response_headers,
        media_type=upstream_response.headers.get("content-type"),
    )
