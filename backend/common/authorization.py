"""Shared Policy Enforcement Point (PEP) client and FastAPI dependencies for UHMS services."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Any
from uuid import UUID

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from common.exceptions import (
    ForbiddenException,
    ServiceUnavailableException,
    UnauthenticatedException,
)
from common.logging import CORRELATION_ID_HEADER, get_correlation_id, get_logger
from common.security import (
    ACTOR_ASSERTION_HEADER,
    RESOURCE_ASSERTION_HEADER,
    SERVICE_TOKEN_HEADER,
    mint_actor_assertion,
    mint_resource_assertion,
    mint_service_token,
    require_service_identity,
)
from shared.context import ActorContext

logger = get_logger("uhms.authorization.pep")


class ResourceContext(BaseModel):
    """Resource metadata resolved by a domain service PEP for PDP evaluation."""

    model_config = ConfigDict(frozen=True)

    type: str = Field(min_length=1, max_length=64)
    id: UUID | str | None = None
    tenant_id: UUID | None = None
    branch_id: UUID | None = None
    department_id: UUID | None = None
    owner_user_id: UUID | None = None
    assigned_user_ids: tuple[UUID, ...] = ()
    created_by: UUID | None = None
    classification: str = Field(default="internal", min_length=1, max_length=32)
    status: str | None = None
    resource_assertion: str | None = None


class AuthorizationDecision(BaseModel):
    """Decision returned by the Authorization PDP."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    decision: str
    reason_code: str
    policy_version: int = 0
    matched_rule_ids: tuple[UUID, ...] = ()
    break_glass_id: UUID | None = None
    obligations: dict[str, Any] = Field(default_factory=dict)


class AuthorizationClient:
    """Async fail-closed PEP client calling `authorization` internal `/evaluate` endpoint."""

    def __init__(
        self,
        *,
        authorization_service_url: str,
        caller_service: str,
        service_private_key: Ed25519PrivateKey,
        service_key_id: str,
        service_token_issuer: str = "uhms-service",
        actor_assertion_issuer: str = "uhms-gateway",
        timeout_seconds: float = 3.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = authorization_service_url.rstrip("/")
        self._caller_service = caller_service
        self._private_key = service_private_key
        self._kid = service_key_id
        self._service_issuer = service_token_issuer
        self._actor_issuer = actor_assertion_issuer
        self._timeout_seconds = timeout_seconds
        self._http_client = http_client

    async def evaluate(
        self,
        *,
        actor: ActorContext,
        action: str,
        resource: ResourceContext | None = None,
        context: dict[str, Any] | None = None,
        raw_actor_assertion: str | None = None,
        sign_resource_assertion: bool = False,
    ) -> AuthorizationDecision:
        """Call `/internal/v1/authorization/evaluate` cleanly; always fails closed."""
        svc_token = mint_service_token(
            caller_service=self._caller_service,
            target_service="authorization",
            private_key=self._private_key,
            kid=self._kid,
            issuer=self._service_issuer,
        )
        actor_token = raw_actor_assertion or mint_actor_assertion(
            actor,
            target_service="authorization",
            private_key=self._private_key,
            kid=self._kid,
            issuer=self._actor_issuer,
            signer_service=self._caller_service,
        )
        headers: dict[str, str] = {
            SERVICE_TOKEN_HEADER: f"Bearer {svc_token}",
            ACTOR_ASSERTION_HEADER: f"Bearer {actor_token}",
        }
        corr_id = actor.correlation_id or get_correlation_id()
        if corr_id:
            headers[CORRELATION_ID_HEADER] = corr_id

        res_obj = resource
        if res_obj is not None and res_obj.resource_assertion:
            headers[RESOURCE_ASSERTION_HEADER] = f"Bearer {res_obj.resource_assertion}"
        elif sign_resource_assertion and res_obj is not None and res_obj.id is not None:
            signed_res = mint_resource_assertion(
                owner_service=self._caller_service,
                resource_type=res_obj.type,
                resource_id=res_obj.id,
                tenant_id=res_obj.tenant_id,
                branch_id=res_obj.branch_id,
                department_id=res_obj.department_id,
                owner_user_id=res_obj.owner_user_id,
                assigned_user_ids=[str(u) for u in res_obj.assigned_user_ids],
                created_by=res_obj.created_by,
                classification=res_obj.classification,
                status=res_obj.status,
                caller_service=self._caller_service,
                permission=action,
                private_key=self._private_key,
                kid=self._kid,
                issuer=self._service_issuer,
            )
            headers[RESOURCE_ASSERTION_HEADER] = f"Bearer {signed_res}"

        resource_payload: dict[str, Any] | None = None
        if res_obj is not None:
            resource_payload = {
                "type": res_obj.type,
                "id": str(res_obj.id) if res_obj.id is not None else None,
                "tenant_id": str(res_obj.tenant_id) if res_obj.tenant_id is not None else None,
                "branch_id": str(res_obj.branch_id) if res_obj.branch_id is not None else None,
                "department_id": str(res_obj.department_id) if res_obj.department_id is not None else None,
                "owner_user_id": str(res_obj.owner_user_id) if res_obj.owner_user_id is not None else None,
                "assigned_user_ids": [str(u) for u in res_obj.assigned_user_ids],
                "created_by": str(res_obj.created_by) if res_obj.created_by is not None else None,
                "classification": res_obj.classification,
                "status": res_obj.status,
            }

        payload: dict[str, Any] = {
            "subject": {
                "user_id": str(actor.user_id) if actor.user_id else None,
                "session_id": str(actor.session_id) if actor.session_id else None,
                "actor_type": actor.actor_type,
                "tenant_id": str(actor.tenant_id) if actor.tenant_id else None,
                "branch_id": str(actor.branch_id) if actor.branch_id else None,
                "amr": list(actor.amr),
            },
            "action": action,
            "resource": resource_payload,
            "context": dict(context or {}),
        }

        client = self._http_client
        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient(timeout=httpx.Timeout(self._timeout_seconds))

        try:
            resp = await client.post(
                f"{self._base_url}/internal/v1/authorization/evaluate",
                headers=headers,
                json=payload,
            )
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            logger.error(
                "Authorization PDP unreachable; failing closed",
                extra={"action": action, "error_type": type(exc).__name__},
            )
            raise ServiceUnavailableException("Authorization service unavailable.") from exc
        finally:
            if owns_client:
                await client.aclose()

        if resp.status_code == 403:
            err_code = "PERMISSION_DENIED"
            err_msg = "Access denied by authorization policy."
            try:
                err_obj = resp.json().get("error", {})
                err_code = err_obj.get("code") or err_code
                err_msg = err_obj.get("message") or err_msg
            except ValueError:
                pass
            raise ForbiddenException(err_msg, error_code=err_code)
        if resp.status_code == 401:
            raise UnauthenticatedException("Authorization rejected caller authentication.")
        if resp.status_code != 200:
            raise ServiceUnavailableException("Authorization evaluation failed.")

        body = resp.json()
        data = body.get("data", body)
        decision = AuthorizationDecision.model_validate(data)
        if not decision.allowed or decision.decision != "allow":
            raise ForbiddenException(
                "Access denied by authorization policy.",
                error_code=decision.reason_code or "PERMISSION_DENIED",
            )
        return decision


def require_permission(
    permission: str,
    *,
    resource_resolver: Callable[[Request], Awaitable[ResourceContext] | ResourceContext] | None = None,
    require_user_actor: bool = True,
) -> Any:
    """FastAPI dependency enforcing an `authorization` PDP decision; always fails closed."""

    async def _dependency(
        request: Request,
        caller: ActorContext = Depends(require_service_identity),
    ) -> AuthorizationDecision:
        if require_user_actor and (caller.actor_type != "user" or caller.user_id is None):
            raise UnauthenticatedException("Authenticated user context is required.")
        client: AuthorizationClient | None = getattr(request.app.state, "authorization_client", None)
        if client is None:
            raise ServiceUnavailableException("Authorization PEP client is not configured.")

        resource_ctx: ResourceContext | None = None
        if resource_resolver is not None:
            resolved = resource_resolver(request)
            resource_ctx = await resolved if inspect.isawaitable(resolved) else resolved

        return await client.evaluate(
            actor=caller,
            action=permission,
            resource=resource_ctx,
            context={
                "client_ip_zone": request.headers.get("X-IP-Zone", "internal"),
            },
        )

    return Depends(_dependency)
