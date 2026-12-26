"""Database wiring, dual-role pools, and hardened platform operator guards for `platform`."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import UTC, datetime

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from common.database import DatabaseManager, create_schema_base
from common.exceptions import ForbiddenException, UnauthenticatedException
from common.security import require_service_identity
from services.platform.config import PlatformSettings
from shared.context import ActorContext

Base = create_schema_base("platform")


async def require_platform_operator(
    request: Request,
    caller: ActorContext = Depends(require_service_identity),
) -> ActorContext:
    """Cryptographically verify Gateway caller, NULL tenant context, and verified MFA."""
    if caller.service_name != "gateway":
        raise ForbiddenException(
            "Platform endpoints only accept requests forwarded by the verified API Gateway.",
            error_code="PLATFORM_GATEWAY_REQUIRED",
        )
    if caller.actor_type != "user" or caller.user_id is None or caller.session_id is None:
        raise UnauthenticatedException("Authenticated platform operator session is required.")
    if caller.tenant_id is not None:
        raise ForbiddenException(
            "X-Tenant-Context is prohibited on platform endpoints.",
            error_code="TENANT_CONTEXT_NOT_ALLOWED",
        )
    if "mfa" not in caller.amr:
        raise ForbiddenException(
            "Multi-factor authentication (MFA) assurance is required for platform operations.",
            error_code="MFA_REQUIRED",
        )
    request.state.actor_context = caller
    return caller


async def require_fresh_mfa_operator(
    request: Request,
    actor: ActorContext = Depends(require_platform_operator),
) -> ActorContext:
    """Require authoritative Auth-issued `mfa_verified_at` within `AUTH_MFA_FRESHNESS_SECONDS`."""
    settings: PlatformSettings = request.app.state.settings
    now_ts = int(datetime.now(UTC).timestamp())
    if (
        actor.mfa_verified_at is None
        or actor.mfa_verified_at > now_ts + 30
        or (now_ts - actor.mfa_verified_at) > settings.AUTH_MFA_FRESHNESS_SECONDS
    ):
        raise ForbiddenException(
            "Fresh interactive MFA step-up verification is required for this sensitive operation.",
            error_code="MFA_STEP_UP_REQUIRED",
        )
    return actor


async def get_db_session(
    request: Request,
    actor: ActorContext = Depends(require_platform_operator),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield a transactional AsyncSession on restricted `svc_platform_runtime` (`tenant_id=None`)."""
    db_manager: DatabaseManager | None = getattr(request.app.state, "db_manager", None)
    if db_manager is None:
        raise RuntimeError("Runtime DatabaseManager is not attached to application state.")
    async with db_manager.session(
        tenant_id=None,
        user_id=actor.user_id,
        internal_service=False,
    ) as session:
        yield session


async def get_internal_db_session(
    request: Request,
    caller: ActorContext = Depends(require_service_identity),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield a transactional AsyncSession on `svc_platform_internal` after cryptographic service auth."""
    if not caller.service_name:
        raise UnauthenticatedException("Verified internal service identity is required.")
    internal_db_manager: DatabaseManager | None = getattr(request.app.state, "internal_db_manager", None)
    if internal_db_manager is None:
        raise RuntimeError("Internal DatabaseManager is not attached to application state.")
    async with internal_db_manager.session(
        tenant_id=None,
        user_id=caller.user_id,
        internal_service=True,
    ) as session:
        yield session
