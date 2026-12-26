"""Shared commercial feature-entitlement client and FastAPI PEP (`require_entitlement`).

Authorization (`require_permission`) establishes user RBAC/ABAC permission.
Commercial entitlements (`require_entitlement`) establish tenant subscription licensing
and emergency platform kill switches. Authorization ALLOW NEVER bypasses a disabled
entitlement or active kill switch; outages fail closed (`503`).
"""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from redis.exceptions import RedisError

from common.exceptions import (
    ForbiddenException,
    ServiceUnavailableException,
    UnauthenticatedException,
)
from common.logging import CORRELATION_ID_HEADER, get_correlation_id, get_logger
from common.redis import RedisManager
from common.security import SERVICE_TOKEN_HEADER, mint_service_token, require_service_identity
from shared.context import ActorContext

logger = get_logger("uhms.platform.entitlements")


def entitlement_version_key(tenant_id: UUID | str) -> str:
    return f"plat:ever:{tenant_id}"


def entitlement_bundle_key(tenant_id: UUID | str, version: int) -> str:
    return f"plat:entitlements:{tenant_id}:v{version}"


def killswitch_key(flag_key: str) -> str:
    return f"plat:killswitch:{flag_key}"


class EntitlementItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    feature_key: str
    enabled: bool
    quota_limit: int | None = None
    reason: str


class TenantEntitlementBundle(BaseModel):
    model_config = ConfigDict(frozen=True)

    tenant_id: UUID
    entitlement_version: int
    entitlements: dict[str, EntitlementItem] = Field(default_factory=dict)


class EntitlementClient:
    """Version-fenced, fail-closed client evaluating commercial tenant feature entitlements."""

    def __init__(
        self,
        *,
        platform_service_url: str,
        caller_service: str,
        service_private_key: Ed25519PrivateKey,
        service_key_id: str,
        redis_manager: RedisManager | None = None,
        service_token_issuer: str = "uhms-service",
        timeout_seconds: float = 3.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = platform_service_url.rstrip("/")
        self._caller_service = caller_service
        self._private_key = service_private_key
        self._kid = service_key_id
        self._redis = redis_manager
        self._issuer = service_token_issuer
        self._timeout_seconds = timeout_seconds
        self._http_client = http_client

    async def check_feature(
        self,
        *,
        tenant_id: UUID,
        feature_key: str,
        correlation_id: str | None = None,
    ) -> EntitlementItem:
        """Verify commercial entitlement for `(tenant_id, feature_key)`, failing closed on outage."""
        if self._redis is None or not self._redis.enabled:
            raise ServiceUnavailableException(
                "Entitlement verification store is unavailable.",
                error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE",
            )

        client = self._redis.get_client()
        if client is None:
            raise ServiceUnavailableException(
                "Entitlement verification store is unavailable.",
                error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE",
            )

        try:
            ks_val, raw_ver = await client.mget(
                killswitch_key(feature_key),
                entitlement_version_key(tenant_id),
            )
            if ks_val == "1":
                raise ForbiddenException(
                    f"Feature '{feature_key}' is disabled by platform kill switch.",
                    error_code="FEATURE_KILL_SWITCH_ACTIVE",
                )
            if isinstance(raw_ver, str) and raw_ver.startswith("v:") and raw_ver[2:].isdigit():
                ver = int(raw_ver[2:])
                raw_bundle = await client.get(entitlement_bundle_key(tenant_id, ver))
                if raw_bundle:
                    bundle = TenantEntitlementBundle.model_validate(json.loads(raw_bundle))
                    item = bundle.entitlements.get(feature_key)
                    if item is not None:
                        if not item.enabled:
                            code = (
                                "FEATURE_KILL_SWITCH_ACTIVE"
                                if item.reason == "KILL_SWITCH_ACTIVE"
                                else "FEATURE_NOT_ENTITLED"
                            )
                            raise ForbiddenException(
                                f"Feature '{feature_key}' is not enabled for this hospital.",
                                error_code=code,
                            )
                        return item
        except (RedisError, OSError, TimeoutError, ValueError) as exc:
            logger.warning(
                "Entitlement Redis check failed; failing closed",
                extra={"feature_key": feature_key, "error_type": type(exc).__name__},
            )
            raise ServiceUnavailableException(
                "Entitlement verification store is unavailable.",
                error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE",
            ) from exc

        # Authoritative internal lookup from `platform` on versioned cache miss.
        svc_tok = mint_service_token(
            caller_service=self._caller_service,
            target_service="platform",
            private_key=self._private_key,
            kid=self._kid,
            issuer=self._issuer,
        )
        headers: dict[str, str] = {SERVICE_TOKEN_HEADER: f"Bearer {svc_tok}"}
        corr = correlation_id or get_correlation_id()
        if corr:
            headers[CORRELATION_ID_HEADER] = corr

        http = self._http_client
        owns_http = http is None
        if http is None:
            http = httpx.AsyncClient(timeout=httpx.Timeout(self._timeout_seconds))
        try:
            resp = await http.get(
                f"{self._base_url}/internal/v1/platform/tenants/{tenant_id}/entitlements",
                headers=headers,
            )
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            raise ServiceUnavailableException(
                "Platform entitlement service is unavailable.",
                error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE",
            ) from exc
        finally:
            if owns_http:
                await http.aclose()

        if resp.status_code != 200:
            raise ServiceUnavailableException(
                "Platform entitlement lookup failed.",
                error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE",
            )

        body = resp.json()
        bundle = TenantEntitlementBundle.model_validate(body.get("data", body))
        item = bundle.entitlements.get(feature_key)
        if item is None or not item.enabled:
            code = (
                "FEATURE_KILL_SWITCH_ACTIVE"
                if item and item.reason == "KILL_SWITCH_ACTIVE"
                else "FEATURE_NOT_ENTITLED"
            )
            raise ForbiddenException(
                f"Feature '{feature_key}' is not enabled for this hospital.",
                error_code=code,
            )
        return item


def require_entitlement(feature_key: str) -> Any:
    """FastAPI dependency enforcing commercial tenant feature entitlement; always fails closed."""

    async def _dependency(
        request: Request,
        caller: ActorContext = Depends(require_service_identity),
    ) -> EntitlementItem:
        if caller.tenant_id is None:
            raise UnauthenticatedException("Tenant context is required for entitlement verification.")
        client: EntitlementClient | None = getattr(request.app.state, "entitlement_client", None)
        if client is None:
            raise ServiceUnavailableException(
                "Entitlement PEP client is not configured.",
                error_code="ENTITLEMENT_DEPENDENCY_UNAVAILABLE",
            )
        return await client.check_feature(
            tenant_id=caller.tenant_id,
            feature_key=feature_key,
            correlation_id=caller.correlation_id,
        )

    return Depends(_dependency)
