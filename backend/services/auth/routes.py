"""Public, authenticated, and internal FastAPI routes for the `auth` microservice."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from common.exceptions import ForbiddenException
from common.logging import get_correlation_id
from common.redis import RedisManager
from common.security import (
    JWKSKeyStore,
    extract_bearer_token,
    require_service_identity,
    validate_user_access_token,
)
from services.auth.config import AuthSettings
from services.auth.database import get_db_session
from services.auth.schemas import (
    InternalProvisionUserRequest,
    InternalUnlockUserRequest,
    InternalUserStatusUpdateRequest,
    LoginRequest,
    LogoutAllResponse,
    LogoutResponse,
    MfaChallengeRequest,
    MfaChallengeResponse,
    MfaEnrollConfirmRequest,
    MfaEnrollConfirmResponse,
    MfaEnrollRequest,
    MfaEnrollResponse,
    MfaFactorPublic,
    MfaVerifyRequest,
    MfaVerifyResponse,
    PasswordChangedResponse,
    PasswordChangeRequest,
    PasswordForgotRequest,
    PasswordForgotResponse,
    PasswordResetRequest,
    PasswordResetResponse,
    RefreshRequest,
    RefreshResponse,
    SessionPublic,
    TokenPairResponse,
    UserPublic,
)
from services.auth.service import AuthService
from shared.context import ActorContext, reset_actor_context, set_actor_context
from shared.schemas import ApiResponse, success_response

public_router = APIRouter(prefix="/auth", tags=["Authentication"])
internal_router = APIRouter(prefix="/internal/v1/auth", tags=["Internal Authentication"])


def _get_auth_service(request: Request) -> AuthService:
    return request.app.state.auth_service


def _get_redis_manager(request: Request) -> RedisManager | None:
    return getattr(request.app.state, "redis_manager", None)


def _extract_client_ip(request: Request) -> str | None:
    forwarded_for = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded_for:
        first_hop = forwarded_for.split(",", 1)[0].strip()
        if first_hop:
            return first_hop
    return request.client.host if request.client else None


async def _require_auth_user(request: Request) -> ActorContext:
    """Validate Bearer EdDSA JWT + fail-closed Redis session revocation."""
    settings: AuthSettings = request.app.state.settings
    auth_service: AuthService = request.app.state.auth_service
    redis_manager: RedisManager | None = getattr(request.app.state, "redis_manager", None)

    token = extract_bearer_token(request.headers.get("Authorization"))
    key_store = JWKSKeyStore(static_keys=auth_service.public_keys)
    actor = await validate_user_access_token(
        token,
        key_store=key_store,
        redis_manager=redis_manager,
        issuer=settings.AUTH_JWT_ISSUER,
        audience=settings.AUTH_JWT_AUDIENCE,
    )
    request.state.actor_context = actor
    return actor


@public_router.get("/.well-known/jwks.json", summary="Public Ed25519 JWKS")
async def get_jwks(response: Response, request: Request) -> dict[str, object]:
    """Return active and overlapping public verification keys."""
    response.headers["Cache-Control"] = "public, max-age=300"
    auth_service = _get_auth_service(request)
    return auth_service.get_jwks()


@public_router.post(
    "/login",
    response_model=ApiResponse[TokenPairResponse],
    summary="Authenticate user credentials",
)
async def login(
    body: LoginRequest,
    request: Request,
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[TokenPairResponse]:
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    redis_manager = _get_redis_manager(request)
    client_ip = _extract_client_ip(request)
    result = await auth_service.login(
        db_session,
        redis_manager,
        body,
        client_ip=client_ip,
        user_agent=request.headers.get("User-Agent"),
        correlation_id=get_correlation_id(),
    )
    return success_response(
        result,
        message="Login successful.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/refresh",
    response_model=ApiResponse[RefreshResponse],
    summary="Rotate refresh token",
)
async def refresh(
    body: RefreshRequest,
    request: Request,
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[RefreshResponse]:
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    redis_manager = _get_redis_manager(request)
    result = await auth_service.refresh_tokens(
        db_session,
        redis_manager,
        body.refresh_token,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        result,
        message="Tokens refreshed.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/logout",
    response_model=ApiResponse[LogoutResponse],
    summary="Revoke current session",
)
async def logout(
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[LogoutResponse]:
    assert actor.user_id is not None and actor.session_id is not None
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    redis_manager = _get_redis_manager(request)
    token = set_actor_context(actor)
    try:
        await auth_service.revoke_session(
            db_session,
            redis_manager,
            user_id=actor.user_id,
            session_id=actor.session_id,
            reason="logout",
            correlation_id=get_correlation_id(),
        )
    finally:
        reset_actor_context(token)

    return success_response(
        LogoutResponse(),
        message="Session revoked.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/logout-all",
    response_model=ApiResponse[LogoutAllResponse],
    summary="Revoke all user sessions",
)
async def logout_all(
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[LogoutAllResponse]:
    assert actor.user_id is not None
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    redis_manager = _get_redis_manager(request)
    count = await auth_service.revoke_all_user_sessions(
        db_session,
        redis_manager,
        user_id=actor.user_id,
        reason="logout_all",
        correlation_id=get_correlation_id(),
    )
    return success_response(
        LogoutAllResponse(revoked_count=count),
        message="All active sessions revoked.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.get(
    "/me",
    response_model=ApiResponse[UserPublic],
    summary="Get current authenticated identity",
)
async def get_me(
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[UserPublic]:
    assert actor.user_id is not None
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    user = await auth_service.get_current_user(
        db_session,
        user_id=actor.user_id,
        session_id=actor.session_id,
    )
    return success_response(
        user,
        message="Current user retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.get(
    "/sessions",
    response_model=ApiResponse[list[SessionPublic]],
    summary="List active sessions for current user",
)
async def list_sessions(
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[list[SessionPublic]]:
    assert actor.user_id is not None
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    sessions = await auth_service.list_user_sessions(
        db_session,
        user_id=actor.user_id,
        current_session_id=actor.session_id,
    )
    return success_response(
        sessions,
        message="Active sessions retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.delete(
    "/sessions/{session_id}",
    response_model=ApiResponse[LogoutResponse],
    summary="Revoke an owned device session",
)
async def delete_session(
    session_id: UUID,
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[LogoutResponse]:
    assert actor.user_id is not None
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    redis_manager = _get_redis_manager(request)
    await auth_service.revoke_session(
        db_session,
        redis_manager,
        user_id=actor.user_id,
        session_id=session_id,
        reason="user_revoked_device",
        correlation_id=get_correlation_id(),
    )
    return success_response(
        LogoutResponse(),
        message="Session revoked.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/password/change",
    response_model=ApiResponse[PasswordChangedResponse],
    summary="Change authenticated user password",
)
async def change_password(
    body: PasswordChangeRequest,
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[PasswordChangedResponse]:
    assert actor.user_id is not None
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    redis_manager = _get_redis_manager(request)
    await auth_service.change_password(
        db_session,
        redis_manager,
        user_id=actor.user_id,
        current_session_id=actor.session_id,
        current_password=body.current_password,
        new_password=body.new_password,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        PasswordChangedResponse(),
        message="Password changed.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/password/forgot",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=ApiResponse[PasswordForgotResponse],
    summary="Request password recovery",
)
async def forgot_password(
    body: PasswordForgotRequest,
    request: Request,
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[PasswordForgotResponse]:
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    redis_manager = _get_redis_manager(request)
    client_ip = _extract_client_ip(request)
    result = await auth_service.request_password_reset(
        db_session,
        redis_manager,
        email=body.email,
        client_ip=client_ip,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        result,
        message=result.message,
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/password/reset",
    response_model=ApiResponse[PasswordResetResponse],
    summary="Complete password recovery",
)
async def reset_password(
    body: PasswordResetRequest,
    request: Request,
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[PasswordResetResponse]:
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    redis_manager = _get_redis_manager(request)
    await auth_service.reset_password(
        db_session,
        redis_manager,
        raw_token=body.token,
        new_password=body.new_password,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        PasswordResetResponse(),
        message="Password reset successful.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.get(
    "/mfa/factors",
    response_model=ApiResponse[list[MfaFactorPublic]],
    summary="List enrolled MFA factors",
)
async def list_mfa_factors(
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[list[MfaFactorPublic]]:
    assert actor.user_id is not None
    settings: AuthSettings = request.app.state.settings
    factors = await _get_auth_service(request).list_mfa_factors(db_session, user_id=actor.user_id)
    return success_response(
        factors,
        message="MFA factors retrieved.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/mfa/enroll",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[MfaEnrollResponse],
    summary="Initiate TOTP MFA enrollment",
)
async def enroll_mfa(
    body: MfaEnrollRequest,
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[MfaEnrollResponse]:
    assert actor.user_id is not None
    settings: AuthSettings = request.app.state.settings
    result = await _get_auth_service(request).enroll_mfa(
        db_session,
        user_id=actor.user_id,
        label=body.label,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        result,
        message="MFA enrollment initiated.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/mfa/enroll/confirm",
    response_model=ApiResponse[MfaEnrollConfirmResponse],
    summary="Confirm TOTP MFA enrollment and generate recovery codes",
)
async def confirm_mfa_enrollment(
    body: MfaEnrollConfirmRequest,
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[MfaEnrollConfirmResponse]:
    assert actor.user_id is not None
    settings: AuthSettings = request.app.state.settings
    result = await _get_auth_service(request).confirm_mfa_enrollment(
        db_session,
        _get_redis_manager(request),
        user_id=actor.user_id,
        factor_id=body.factor_id,
        code=body.code,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        result,
        message="MFA factor confirmed.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/mfa/challenge",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[MfaChallengeResponse],
    summary="Create single-use session-bound MFA challenge",
)
async def create_mfa_challenge(
    body: MfaChallengeRequest,
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[MfaChallengeResponse]:
    assert actor.user_id is not None and actor.session_id is not None
    settings: AuthSettings = request.app.state.settings
    result = await _get_auth_service(request).create_mfa_challenge(
        db_session,
        _get_redis_manager(request),
        user_id=actor.user_id,
        session_id=actor.session_id,
        purpose=body.purpose,
    )
    return success_response(
        result,
        message="MFA challenge created.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@public_router.post(
    "/mfa/verify",
    response_model=ApiResponse[MfaVerifyResponse],
    summary="Verify MFA proof and mint Access JWT with authoritative `mfa_verified_at`",
)
async def verify_mfa_challenge(
    body: MfaVerifyRequest,
    request: Request,
    actor: ActorContext = Depends(_require_auth_user),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[MfaVerifyResponse]:
    assert actor.user_id is not None and actor.session_id is not None
    settings: AuthSettings = request.app.state.settings
    result = await _get_auth_service(request).verify_mfa_challenge(
        db_session,
        _get_redis_manager(request),
        user_id=actor.user_id,
        session_id=actor.session_id,
        challenge_id=body.challenge_id,
        code=body.code,
        recovery_code=body.recovery_code,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        result,
        message="MFA verified.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.post(
    "/users",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[UserPublic],
    summary="Provision user identity (internal service-auth only)",
)
async def internal_provision_user(
    body: InternalProvisionUserRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    caller_actor: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[UserPublic]:
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    user = await auth_service.provision_user(
        db_session,
        body,
        caller_service=caller_actor.service_name or "unknown",
        correlation_id=get_correlation_id(),
        idempotency_key=idempotency_key,
    )
    return success_response(
        user,
        message="User identity provisioned.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.post(
    "/users/{user_id}/unlock",
    response_model=ApiResponse[UserPublic],
    summary="Unlock user account (internal service-auth only)",
)
async def internal_unlock_user(
    user_id: UUID,
    body: InternalUnlockUserRequest,
    request: Request,
    caller_actor: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[UserPublic]:
    settings: AuthSettings = request.app.state.settings
    auth_service = _get_auth_service(request)
    user = await auth_service.unlock_user(
        db_session,
        user_id=user_id,
        actor_service=caller_actor.service_name or "unknown",
        actor_user_id=caller_actor.user_id,
        reason=body.reason,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        user,
        message="User account unlocked.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.get(
    "/users/lookup",
    response_model=ApiResponse[UserPublic],
    summary="Internal user identity lookup by email or user_id",
)
async def internal_lookup_user(
    request: Request,
    email: str | None = Query(default=None),
    user_id: UUID | None = Query(default=None),
    caller_actor: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[UserPublic]:
    if caller_actor.service_name not in ("platform", "auth"):
        raise ForbiddenException("Unauthorized caller for user lookup.", error_code="CALLER_SERVICE_UNTRUSTED")
    settings: AuthSettings = request.app.state.settings
    user = await _get_auth_service(request).lookup_user_internal(
        db_session,
        email=email,
        user_id=user_id,
    )
    return success_response(
        user,
        message="User identity found.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )


@internal_router.patch(
    "/users/{user_id}/status",
    response_model=ApiResponse[UserPublic],
    summary="Internal user status update with session revocation",
)
async def internal_update_user_status(
    user_id: UUID,
    body: InternalUserStatusUpdateRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    caller_actor: ActorContext = Depends(require_service_identity),
    db_session: AsyncSession = Depends(get_db_session),
) -> ApiResponse[UserPublic]:
    if caller_actor.service_name not in ("platform", "auth"):
        raise ForbiddenException("Unauthorized caller for user status update.", error_code="CALLER_SERVICE_UNTRUSTED")
    settings: AuthSettings = request.app.state.settings
    user = await _get_auth_service(request).update_user_status_internal(
        db_session,
        _get_redis_manager(request),
        user_id=user_id,
        payload=body,
        caller_service=caller_actor.service_name or "unknown",
        actor_user_id=caller_actor.user_id,
        idempotency_key=idempotency_key,
        correlation_id=get_correlation_id(),
    )
    return success_response(
        user,
        message="User account status updated.",
        correlation_id=get_correlation_id(),
        service=settings.SERVICE_NAME,
        version=settings.SERVICE_VERSION,
    )
