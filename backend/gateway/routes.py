"""API Gateway routing, edge security enforcement, and async HTTP forwarding."""

from __future__ import annotations

import json

import httpx
from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel

from common.exceptions import (
    ExternalServiceException,
    ForbiddenException,
    NotFoundException,
    UHMSException,
    ValidationException,
)
from common.logging import CORRELATION_ID_HEADER, get_correlation_id, get_logger
from common.redis import RedisManager
from common.security import (
    ACTOR_ASSERTION_HEADER,
    RESERVED_INTERNAL_HEADERS,
    SERVICE_TOKEN_HEADER,
    TENANT_CONTEXT_HEADER,
    JWKSKeyStore,
    enforce_rate_limit,
    extract_bearer_token,
    mint_actor_assertion,
    mint_service_token,
    validate_tenant_context_token,
    validate_user_access_token,
)
from gateway.config import GatewaySettings
from shared.context import ActorContext, reset_actor_context, set_actor_context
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

_PUBLIC_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "info"),
        ("GET", "ping"),
        ("POST", "auth/login"),
        ("POST", "auth/refresh"),
        ("POST", "auth/password/forgot"),
        ("POST", "auth/password/reset"),
        ("GET", "auth/.well-known/jwks.json"),
        ("GET", "tenant/.well-known/jwks.json"),
    }
)

_AUTHENTICATED_GLOBAL_PATHS: frozenset[str] = frozenset(
    {
        "tenant/my-tenants",
        "tenant/context/select",
        "tenant/context/clear",
    }
)

_OPTIONAL_TENANT_CONTEXT_PATHS: frozenset[str] = frozenset(
    {
        "authorization/my-permissions",
    }
)


class GatewayInfo(BaseModel):
    """Gateway metadata and registered upstream service routes."""

    service: str
    version: str
    environment: str
    upstreams: dict[str, str]


def _extract_connection_tokens(headers: httpx.Headers | dict[str, str]) -> set[str]:
    """Parse header names listed in the Connection header per RFC 7230 Section 6.1."""
    raw = headers.get("connection", "")
    return {token.strip().lower() for token in raw.split(",") if token.strip()}


def _is_public_route(method: str, cleaned_path: str) -> bool:
    return (method.upper(), cleaned_path) in _PUBLIC_ALLOWLIST


def _is_platform_authorization_route(cleaned_path: str) -> bool:
    return cleaned_path == "authorization/platform" or cleaned_path.startswith("authorization/platform/")


def _is_platform_service_route(cleaned_path: str) -> bool:
    return cleaned_path == "platform" or cleaned_path.startswith("platform/")


def _requires_tenant_context(cleaned_path: str) -> bool:
    """Fail-closed classification: tenant/* and non-global authorization/* require X-Tenant-Context."""
    if cleaned_path in _AUTHENTICATED_GLOBAL_PATHS or cleaned_path in _OPTIONAL_TENANT_CONTEXT_PATHS:
        return False
    if _is_platform_authorization_route(cleaned_path) or _is_platform_service_route(cleaned_path):
        return False
    return (
        cleaned_path == "tenant"
        or cleaned_path.startswith("tenant/")
        or cleaned_path == "authorization"
        or cleaned_path.startswith("authorization/")
    )


def _normalize_relative_path(path: str) -> str:
    """Reject traversal segments and collapse duplicate/trailing slashes."""
    raw_parts = path.split("/")
    if any(seg in {".", ".."} for seg in raw_parts):
        raise ValidationException("Invalid upstream request path.")
    cleaned = "/".join(seg for seg in raw_parts if seg)
    if not cleaned:
        raise ValidationException("Invalid upstream request path.")
    return cleaned


def _resolve_upstream(path: str, settings: GatewaySettings) -> tuple[str, str, str]:
    """Resolve service name, upstream base URL, and target path from an API v1 relative path."""
    cleaned = _normalize_relative_path(path)
    if cleaned == "internal" or cleaned.startswith("internal/"):
        raise NotFoundException("Endpoint not found.")

    route_table: tuple[tuple[str, str, str], ...] = (
        ("auth/", "auth", settings.AUTH_SERVICE_URL),
        ("tenant/", "tenant", settings.TENANT_SERVICE_URL),
        ("authorization/", "authorization", settings.AUTHORIZATION_SERVICE_URL),
        ("platform/", "platform", settings.PLATFORM_SERVICE_URL),
        ("info", "base", settings.BASE_SERVICE_URL),
        ("ping", "base", settings.BASE_SERVICE_URL),
    )
    target_path = f"{settings.API_V1_PREFIX}/{cleaned}"
    for prefix, service_name, base_url in route_table:
        if cleaned == prefix.rstrip("/") or cleaned.startswith(prefix):
            return service_name, base_url, target_path
    return "base", settings.BASE_SERVICE_URL, target_path


def _filter_request_headers(
    request: Request,
    *,
    correlation_id: str | None,
    service_token: str | None,
    actor_assertion: str | None,
) -> dict[str, str]:
    """Strip hop-by-hop and client-spoofed identity headers, then attach trusted headers."""
    connection_tokens = _extract_connection_tokens(request.headers)
    blocked = (
        _HOP_BY_HOP_HEADERS
        | connection_tokens
        | RESERVED_INTERNAL_HEADERS
        | {CORRELATION_ID_HEADER.lower()}
    )

    forwarded: dict[str, str] = {}
    for key, value in request.headers.items():
        if key.lower() not in blocked:
            forwarded[key] = value

    if correlation_id:
        forwarded[CORRELATION_ID_HEADER] = correlation_id
    if service_token:
        forwarded[SERVICE_TOKEN_HEADER] = f"Bearer {service_token}"
    if actor_assertion:
        forwarded[ACTOR_ASSERTION_HEADER] = f"Bearer {actor_assertion}"
    if request.client and request.client.host:
        forwarded.setdefault("X-Forwarded-For", request.client.host)
    return forwarded


def _filter_response_headers(
    upstream_headers: httpx.Headers,
    correlation_id: str | None,
) -> dict[str, str]:
    """Strip hop-by-hop and decoded-encoding response headers, preserving correlation ID."""
    connection_tokens = _extract_connection_tokens(upstream_headers)
    blocked = (
        _HOP_BY_HOP_HEADERS
        | connection_tokens
        | {"content-encoding", CORRELATION_ID_HEADER.lower()}
    )

    filtered: dict[str, str] = {}
    for key, value in upstream_headers.items():
        if key.lower() not in blocked:
            filtered[key] = value

    if correlation_id:
        filtered[CORRELATION_ID_HEADER] = correlation_id
    return filtered


async def _get_http_client(request: Request, timeout_s: float) -> httpx.AsyncClient:
    """Return the shared app-scoped AsyncClient, lazily creating one if needed."""
    client: httpx.AsyncClient | None = getattr(request.app.state, "http_client", None)
    if client is None:
        client = httpx.AsyncClient(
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
        upstreams={
            "base": settings.BASE_SERVICE_URL,
            "auth": settings.AUTH_SERVICE_URL,
            "tenant": settings.TENANT_SERVICE_URL,
            "authorization": settings.AUTHORIZATION_SERVICE_URL,
            "platform": settings.PLATFORM_SERVICE_URL,
        },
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
    """Enforce edge security and forward API v1 requests asynchronously to upstream services."""
    settings: GatewaySettings = request.app.state.settings
    cleaned_path = _normalize_relative_path(path)

    # Prevent gateway self-routing loops on unmatched /gateway/* subpaths.
    if cleaned_path == "gateway" or cleaned_path.startswith("gateway/"):
        raise UHMSException(
            "Gateway endpoint not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="NOT_FOUND",
        )

    service_name, base_url, target_path = _resolve_upstream(cleaned_path, settings)
    correlation_id = getattr(request.state, "correlation_id", None) or get_correlation_id()

    body = await request.body()
    if len(body) > settings.GATEWAY_MAX_BODY_BYTES:
        raise UHMSException(
            "Request body exceeds maximum allowed size.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            error_code="PAYLOAD_TOO_LARGE",
        )

    client = await _get_http_client(request, timeout_s=settings.GATEWAY_UPSTREAM_TIMEOUT_SECONDS)
    redis_manager: RedisManager | None = getattr(request.app.state, "redis_manager", None)
    key_store: JWKSKeyStore = request.app.state.jwks_store
    tenant_key_store: JWKSKeyStore | None = getattr(request.app.state, "tenant_jwks_store", None)
    gateway_private_key = request.app.state.gateway_private_key

    actor = ActorContext(actor_type="anonymous", correlation_id=correlation_id)
    is_public = _is_public_route(request.method, cleaned_path)

    if settings.GATEWAY_ENFORCE_EDGE_AUTH and not is_public:
        client_ip = request.client.host if request.client else "unknown"
        await enforce_rate_limit(
            redis_manager,
            bucket_key=f"rl:gw:ip:{client_ip}",
            max_attempts=settings.GATEWAY_RATE_LIMIT_MAX,
            window_seconds=settings.GATEWAY_RATE_LIMIT_WINDOW_SECONDS,
        )
        raw_token = extract_bearer_token(request.headers.get("Authorization"))
        actor = await validate_user_access_token(
            raw_token,
            key_store=key_store,
            redis_manager=redis_manager,
            issuer=settings.AUTH_JWT_ISSUER,
            audience=settings.AUTH_JWT_AUDIENCE,
            http_client=client,
        )
        raw_tctx = (request.headers.get(TENANT_CONTEXT_HEADER) or "").strip()
        if (_is_platform_authorization_route(cleaned_path) or _is_platform_service_route(cleaned_path)) and raw_tctx:
            raise ForbiddenException(
                "X-Tenant-Context is prohibited on platform endpoints.",
                error_code="TENANT_CONTEXT_NOT_ALLOWED",
            )
        if _is_platform_service_route(cleaned_path):
            if "mfa" not in actor.amr:
                raise ForbiddenException(
                    "Multi-factor authentication (MFA) assurance is required for platform operations.",
                    error_code="MFA_REQUIRED",
                )
            if request.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
                await enforce_rate_limit(
                    redis_manager,
                    bucket_key=f"rl:gw:platform:{actor.user_id}:{client_ip}",
                    max_attempts=settings.GATEWAY_PLATFORM_RATE_LIMIT_MAX,
                    window_seconds=settings.GATEWAY_PLATFORM_RATE_LIMIT_WINDOW_SECONDS,
                )
        must_verify_tctx = _requires_tenant_context(cleaned_path) or (
            cleaned_path in _OPTIONAL_TENANT_CONTEXT_PATHS and bool(raw_tctx)
        )
        if must_verify_tctx:
            if tenant_key_store is None:
                raise ExternalServiceException("Tenant verification key store is unavailable.")
            if not raw_tctx:
                raise ForbiddenException(
                    "Signed X-Tenant-Context header is required for this endpoint.",
                    error_code="TENANT_CONTEXT_REQUIRED",
                )
            async def _verify_tenant_context_authoritative(
                *,
                user_id: object,
                tenant_id: object,
                branch_id: object | None,
                jti: object,
                membership_version: int,
                hospital_version: int,
                branch_version: int,
                token_exp: int,
            ) -> None:
                verify_service_tok = mint_service_token(
                    caller_service="gateway",
                    target_service="tenant",
                    private_key=gateway_private_key,
                    kid=settings.GATEWAY_SERVICE_KEY_ID,
                    issuer=settings.SERVICE_TOKEN_ISSUER,
                )
                try:
                    verify_resp = await client.post(
                        f"{settings.TENANT_SERVICE_URL.rstrip('/')}/internal/v1/tenant/context/verify",
                        headers={
                            SERVICE_TOKEN_HEADER: f"Bearer {verify_service_tok}",
                            CORRELATION_ID_HEADER: correlation_id,
                        },
                        json={
                            "user_id": str(user_id),
                            "tenant_id": str(tenant_id),
                            "branch_id": str(branch_id) if branch_id is not None else None,
                            "jti": str(jti),
                            "membership_version": membership_version,
                            "hospital_version": hospital_version,
                            "branch_version": branch_version,
                            "token_exp": token_exp,
                        },
                    )
                except (httpx.TimeoutException, httpx.RequestError) as exc:
                    raise ExternalServiceException(
                        "Authoritative tenant verification service is unavailable."
                    ) from exc
                if verify_resp.status_code == status.HTTP_200_OK:
                    return
                if verify_resp.status_code == status.HTTP_403_FORBIDDEN:
                    err_code = "TENANT_CONTEXT_INVALID"
                    err_msg = "Tenant context is not active or valid."
                    try:
                        err_body = verify_resp.json().get("error", {})
                        err_code = err_body.get("code") or err_code
                        err_msg = err_body.get("message") or err_msg
                    except ValueError:
                        pass
                    raise ForbiddenException(err_msg, error_code=err_code)
                raise ExternalServiceException("Authoritative tenant verification failed.")

            actor = await validate_tenant_context_token(
                raw_tctx,
                actor=actor,
                key_store=tenant_key_store,
                redis_manager=redis_manager,
                issuer=settings.TENANT_JWT_ISSUER,
                audience=settings.TENANT_JWT_AUDIENCE,
                http_client=client,
                authoritative_verifier=_verify_tenant_context_authoritative,
            )
        request.state.actor_context = actor

    service_token = mint_service_token(
        caller_service="gateway",
        target_service=service_name,
        private_key=gateway_private_key,
        kid=settings.GATEWAY_SERVICE_KEY_ID,
        issuer=settings.SERVICE_TOKEN_ISSUER,
    )
    actor_assertion = mint_actor_assertion(
        actor,
        target_service=service_name,
        private_key=gateway_private_key,
        kid=settings.GATEWAY_SERVICE_KEY_ID,
        issuer=settings.ACTOR_ASSERTION_ISSUER,
    )

    body_to_forward = body
    extra_content_type: str | None = None
    if request.method == "POST" and cleaned_path == "tenant/context/clear" and not body_to_forward:
        raw_tctx_to_clear = (request.headers.get(TENANT_CONTEXT_HEADER) or "").strip()
        if raw_tctx_to_clear:
            body_to_forward = json.dumps({"tenant_context_token": raw_tctx_to_clear}).encode("utf-8")
            extra_content_type = "application/json"

    headers = _filter_request_headers(
        request,
        correlation_id=correlation_id,
        service_token=service_token,
        actor_assertion=actor_assertion,
    )
    if extra_content_type is not None:
        headers["content-type"] = extra_content_type

    target_url = f"{base_url}{target_path}"
    ctx_token = set_actor_context(actor)
    try:
        upstream_response = await client.request(
            method=request.method,
            url=target_url,
            params=request.query_params,
            headers=headers,
            content=body_to_forward if body_to_forward else None,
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
    finally:
        reset_actor_context(ctx_token)

    response_headers = _filter_response_headers(upstream_response.headers, correlation_id)
    return Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
        headers=response_headers,
        media_type=upstream_response.headers.get("content-type"),
    )
