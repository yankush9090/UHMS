"""Core domain service logic for UHMS Authentication and Identity (`auth`)."""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4, uuid5

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from common.exceptions import (
    AccountLockedException,
    ConflictException,
    ForbiddenException,
    InvalidCredentialsException,
    NotFoundException,
    UnauthenticatedException,
    ValidationException,
)
from common.outbox import build_outbox_record
from common.redis import RedisManager
from common.security import (
    build_totp_provisioning_uri,
    decrypt_aead_secret,
    ed25519_public_key_to_jwk,
    encode_eddsa_jwt,
    encrypt_aead_secret,
    encrypt_outbox_payload,
    enforce_rate_limit,
    generate_totp_secret,
    hash_recovery_code,
    load_ed25519_private_key,
    load_ed25519_public_key,
    revoke_session_in_redis,
    verify_totp_code,
)
from services.auth.config import AuthSettings
from services.auth.models import (
    AccountStatus,
    AuthOutboxEvent,
    AuthProcessedEvent,
    MfaChallenge,
    MfaFactorStatus,
    MfaRecoveryCode,
    PasswordResetToken,
    RefreshToken,
    Session,
    User,
    UserCredential,
    UserMfaFactor,
)
from services.auth.schemas import (
    InternalProvisionUserRequest,
    InternalUserStatusUpdateRequest,
    LoginRequest,
    MfaChallengeResponse,
    MfaEnrollConfirmResponse,
    MfaEnrollResponse,
    MfaFactorPublic,
    MfaVerifyResponse,
    PasswordForgotResponse,
    RefreshResponse,
    SessionPublic,
    TokenPairResponse,
    UserPublic,
)

_COMMON_PASSWORDS = frozenset(
    {
        "password1234",
        "password123!",
        "qwerty123456",
        "123456789012",
        "admin123456!",
        "welcome12345",
        "changeme123!",
        "uhms12345678",
    }
)
_PROVISION_IDEMPOTENCY_NS = UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


class AuthService:
    """Encapsulates identity, credential, token, session, and lockout business rules."""

    def __init__(self, settings: AuthSettings) -> None:
        self._settings = settings
        self._hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
        self._dummy_hash = self._hasher.hash("DummyPassword!ForConstantTime99")
        assert settings.AUTH_JWT_PRIVATE_KEY_PEM is not None
        self._private_key: Ed25519PrivateKey = load_ed25519_private_key(
            settings.AUTH_JWT_PRIVATE_KEY_PEM
        )
        self._public_keys: dict[str, Ed25519PublicKey] = {
            settings.AUTH_JWT_KEY_ID: self._private_key.public_key()
        }
        for kid, pem in settings.parsed_extra_public_keys().items():
            self._public_keys[kid] = load_ed25519_public_key(pem)

    @property
    def public_keys(self) -> dict[str, Ed25519PublicKey]:
        return self._public_keys

    def get_jwks(self) -> dict[str, list[dict[str, Any]]]:
        """Build JWKS payload containing active and overlapping Ed25519 public keys."""
        return {
            "keys": [
                ed25519_public_key_to_jwk(pub, kid=kid)
                for kid, pub in self._public_keys.items()
            ]
        }

    @staticmethod
    def hash_opaque_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    @staticmethod
    def generate_opaque_token() -> str:
        return secrets.token_urlsafe(32)

    def validate_password_policy(self, password: str) -> None:
        """Validate password policy strictly with no silent truncation."""
        if len(password) < self._settings.AUTH_PASSWORD_MIN_LENGTH:
            raise ValidationException(
                f"Password must be at least {self._settings.AUTH_PASSWORD_MIN_LENGTH} characters."
            )
        if len(password) > self._settings.AUTH_PASSWORD_MAX_LENGTH:
            raise ValidationException(
                f"Password must not exceed {self._settings.AUTH_PASSWORD_MAX_LENGTH} characters."
            )
        if password.lower() in _COMMON_PASSWORDS:
            raise ValidationException("Password is too common. Choose a stronger password.")
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_symbol = any(not c.isalnum() for c in password)
        if not (has_upper and has_lower and has_digit and has_symbol):
            raise ValidationException(
                "Password must include uppercase, lowercase, numeric, and special characters."
            )

    def hash_password(self, password: str) -> str:
        self.validate_password_policy(password)
        return self._hasher.hash(password)

    def verify_password(self, password_hash: str | None, candidate: str) -> bool:
        """Verify candidate password with constant-time dummy verification on missing user."""
        target = password_hash or self._dummy_hash
        try:
            ok = self._hasher.verify(target, candidate)
            return bool(password_hash is not None and ok)
        except VerifyMismatchError:
            return False

    def _mint_access_token(
        self,
        user: User,
        session: Session,
        *,
        amr: list[str],
        mfa_verified_at: datetime | None = None,
    ) -> str:
        now = datetime.now(UTC)
        claims: dict[str, Any] = {
            "iss": self._settings.AUTH_JWT_ISSUER,
            "aud": self._settings.AUTH_JWT_AUDIENCE,
            "sub": str(user.id),
            "sid": str(session.id),
            "jti": str(uuid4()),
            "iat": int(now.timestamp()),
            "exp": int(
                (now + timedelta(seconds=self._settings.AUTH_ACCESS_TOKEN_TTL_SECONDS)).timestamp()
            ),
            "token_type": "access",
            "amr": amr,
            "ver": user.auth_version,
        }
        if mfa_verified_at is not None and "mfa" in amr:
            mfa_ts = int(mfa_verified_at.timestamp())
            claims["mfa_verified_at"] = mfa_ts
            claims["auth_time"] = mfa_ts
        return encode_eddsa_jwt(
            claims,
            private_key=self._private_key,
            kid=self._settings.AUTH_JWT_KEY_ID,
        )

    @staticmethod
    def _to_user_public(user: User, session_id: UUID | None = None) -> UserPublic:
        return UserPublic(
            id=user.id,
            email=user.email,
            username=user.username,
            status=user.status.value,
            email_verified_at=user.email_verified_at,
            phone_verified_at=user.phone_verified_at,
            must_change_password=user.must_change_password,
            session_id=session_id,
        )

    async def provision_user(
        self,
        session: AsyncSession,
        payload: InternalProvisionUserRequest,
        *,
        caller_service: str,
        correlation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> UserPublic:
        """Provision a global user identity via an authenticated internal service."""
        if idempotency_key:
            idem_event_id = uuid5(_PROVISION_IDEMPOTENCY_NS, f"provision:{idempotency_key}")
            existing_idem = await session.get(AuthProcessedEvent, idem_event_id)
            if existing_idem is not None:
                # Format: "auth.internal.provision_user:<user_uuid>"
                parts = existing_idem.event_name.split(":", 1)
                if len(parts) == 2:
                    existing_user = await session.get(User, UUID(parts[1]))
                    if existing_user is not None and existing_user.deleted_at is None:
                        return self._to_user_public(existing_user)

        duplicate_stmt = select(User).where(
            User.deleted_at.is_(None),
            or_(
                func.lower(User.email) == payload.email,
                func.lower(User.username) == payload.username if payload.username else False,
            ),
        )
        if await session.scalar(duplicate_stmt) is not None:
            raise ConflictException(
                "An identity with the provided email or username already exists.",
                error_code="IDENTITY_ALREADY_EXISTS",
            )

        # Status is strictly controlled by Auth provisioning policy, never caller-chosen.
        if payload.require_verification or payload.password is None:
            account_status = AccountStatus.PENDING_VERIFICATION
        else:
            account_status = AccountStatus.ACTIVE

        user = User(
            email=payload.email,
            username=payload.username,
            phone_e164=payload.phone_e164,
            status=account_status,
            must_change_password=payload.must_change_password,
        )
        session.add(user)
        try:
            await session.flush()
        except IntegrityError as exc:
            raise ConflictException(
                "An identity with the provided email or username already exists.",
                error_code="IDENTITY_ALREADY_EXISTS",
            ) from exc

        if payload.password is not None:
            cred = UserCredential(
                user_id=user.id,
                password_hash=self.hash_password(payload.password),
                password_updated_at=datetime.now(UTC),
            )
            session.add(cred)

        if idempotency_key:
            idem_event_id = uuid5(_PROVISION_IDEMPOTENCY_NS, f"provision:{idempotency_key}")
            session.add(
                AuthProcessedEvent(
                    event_id=idem_event_id,
                    event_name=f"auth.internal.provision_user:{user.id}",
                )
            )

        session.add(
            build_outbox_record(
                AuthOutboxEvent,
                event_name="auth.user.registered.v1",
                correlation_id=correlation_id,
                payload={
                    "user_id": str(user.id),
                    "status": user.status.value,
                    "provisioned_by": caller_service,
                },
            )
        )
        await session.flush()
        return self._to_user_public(user)

    async def login(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        payload: LoginRequest,
        *,
        client_ip: str | None = None,
        user_agent: str | None = None,
        correlation_id: str | None = None,
    ) -> TokenPairResponse:
        """Authenticate email/username + password with fail-closed rate limit and lockout."""
        normalized_identifier = payload.identifier.strip().lower()
        await enforce_rate_limit(
            redis_manager,
            bucket_key=f"rl:login:ip:{client_ip or 'unknown'}",
            max_attempts=self._settings.AUTH_LOGIN_RATE_LIMIT_MAX,
            window_seconds=self._settings.AUTH_LOGIN_RATE_LIMIT_WINDOW_SECONDS,
        )
        await enforce_rate_limit(
            redis_manager,
            bucket_key=f"rl:login:id:{self.hash_opaque_token(normalized_identifier)}",
            max_attempts=self._settings.AUTH_LOGIN_RATE_LIMIT_MAX,
            window_seconds=self._settings.AUTH_LOGIN_RATE_LIMIT_WINDOW_SECONDS,
        )

        stmt = (
            select(User)
            .where(
                User.deleted_at.is_(None),
                or_(
                    func.lower(User.email) == normalized_identifier,
                    func.lower(User.username) == normalized_identifier,
                ),
            )
            .with_for_update()
        )
        user = await db_session.scalar(stmt)
        now = datetime.now(UTC)

        if user is None:
            self.verify_password(None, payload.password)
            db_session.add(
                build_outbox_record(
                    AuthOutboxEvent,
                    event_name="auth.login.failed.v1",
                    correlation_id=correlation_id,
                    payload={"reason": "invalid_credentials"},
                )
            )
            await db_session.commit()
            raise InvalidCredentialsException()

        if user.status == AccountStatus.LOCKED:
            if user.locked_until and user.locked_until <= now:
                user.status = AccountStatus.ACTIVE
                user.failed_login_attempts = 0
                user.locked_until = None
            else:
                raise AccountLockedException()

        if user.status in {AccountStatus.SUSPENDED, AccountStatus.DEACTIVATED, AccountStatus.PENDING_VERIFICATION}:
            self.verify_password(None, payload.password)
            raise InvalidCredentialsException()

        cred = await db_session.scalar(
            select(UserCredential).where(UserCredential.user_id == user.id)
        )
        if cred is None or not self.verify_password(cred.password_hash, payload.password):
            user.failed_login_attempts += 1
            user.last_failed_login_at = now
            db_session.add(
                build_outbox_record(
                    AuthOutboxEvent,
                    event_name="auth.login.failed.v1",
                    correlation_id=correlation_id,
                    payload={"user_id": str(user.id), "reason": "invalid_credentials"},
                )
            )
            if user.failed_login_attempts >= self._settings.AUTH_MAX_FAILED_LOGIN_ATTEMPTS:
                user.status = AccountStatus.LOCKED
                user.locked_until = now + timedelta(
                    seconds=self._settings.AUTH_LOCKOUT_DURATION_SECONDS
                )
                db_session.add(
                    build_outbox_record(
                        AuthOutboxEvent,
                        event_name="auth.account.locked.v1",
                        correlation_id=correlation_id,
                        payload={
                            "user_id": str(user.id),
                            "locked_until": user.locked_until.isoformat(),
                        },
                    )
                )
                await db_session.commit()
                raise AccountLockedException()
            await db_session.commit()
            raise InvalidCredentialsException()

        # Successful authentication: reset lockout counters & issue session + tokens.
        user.failed_login_attempts = 0
        user.last_failed_login_at = None
        user.locked_until = None

        auth_session = Session(
            user_id=user.id,
            device_name=payload.device_name.strip()[:120],
            user_agent=(user_agent or "")[:512] or None,
            ip_address=client_ip,
            last_active_at=now,
            expires_at=now + timedelta(seconds=self._settings.AUTH_REFRESH_TOKEN_TTL_SECONDS),
        )
        db_session.add(auth_session)
        await db_session.flush()

        raw_refresh = self.generate_opaque_token()
        refresh_row = RefreshToken(
            session_id=auth_session.id,
            user_id=user.id,
            token_hash=self.hash_opaque_token(raw_refresh),
            family_id=uuid4(),
            expires_at=auth_session.expires_at,
            created_at=now,
        )
        db_session.add(refresh_row)
        db_session.add(
            build_outbox_record(
                AuthOutboxEvent,
                event_name="auth.login.succeeded.v1",
                correlation_id=correlation_id,
                payload={"user_id": str(user.id), "session_id": str(auth_session.id)},
            )
        )
        await db_session.flush()

        access_token = self._mint_access_token(user, auth_session, amr=["pwd"])
        return TokenPairResponse(
            access_token=access_token,
            refresh_token=raw_refresh,
            expires_in=self._settings.AUTH_ACCESS_TOKEN_TTL_SECONDS,
            session_id=auth_session.id,
            user=self._to_user_public(user, session_id=auth_session.id),
        )

    async def refresh_tokens(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        raw_refresh_token: str,
        *,
        correlation_id: str | None = None,
    ) -> RefreshResponse:
        """Atomically rotate a single-use refresh token and revoke family on reuse."""
        token_hash = self.hash_opaque_token(raw_refresh_token)
        token_row = await db_session.scalar(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash).with_for_update()
        )
        if token_row is None:
            raise UnauthenticatedException("Invalid refresh token.")

        now = datetime.now(UTC)
        # Reuse detection: already used or explicitly revoked token presented again.
        if token_row.used_at is not None or token_row.revoked_at is not None:
            family_tokens = list(
                (
                    await db_session.scalars(
                        select(RefreshToken)
                        .where(RefreshToken.family_id == token_row.family_id)
                        .with_for_update()
                    )
                ).all()
            )
            for item in family_tokens:
                if item.revoked_at is None:
                    item.revoked_at = now
            auth_session = await db_session.scalar(
                select(Session).where(Session.id == token_row.session_id).with_for_update()
            )
            if auth_session is not None and auth_session.revoked_at is None:
                auth_session.revoked_at = now
                auth_session.revocation_reason = "refresh_token_reuse_detected"
            await revoke_session_in_redis(
                redis_manager,
                session_id=token_row.session_id,
                ttl_seconds=self._settings.AUTH_ACCESS_TOKEN_TTL_SECONDS,
            )
            db_session.add(
                build_outbox_record(
                    AuthOutboxEvent,
                    event_name="auth.token.reuse_detected.v1",
                    correlation_id=correlation_id,
                    payload={
                        "user_id": str(token_row.user_id),
                        "session_id": str(token_row.session_id),
                        "family_id": str(token_row.family_id),
                    },
                )
            )
            await db_session.commit()
            raise UnauthenticatedException("Refresh token reuse detected. Session revoked.")

        if token_row.expires_at <= now:
            raise UnauthenticatedException("Refresh token expired.")

        auth_session = await db_session.scalar(
            select(Session).where(Session.id == token_row.session_id).with_for_update()
        )
        if auth_session is None or auth_session.revoked_at is not None or auth_session.expires_at <= now:
            raise UnauthenticatedException("Session is no longer active.")

        user = await db_session.scalar(
            select(User).where(User.id == token_row.user_id, User.deleted_at.is_(None))
        )
        if user is None or user.status != AccountStatus.ACTIVE:
            raise UnauthenticatedException("User account is not active.")

        new_raw_refresh = self.generate_opaque_token()
        new_token_id = uuid4()
        token_row.used_at = now
        token_row.replaced_by_token_id = new_token_id

        db_session.add(
            RefreshToken(
                id=new_token_id,
                session_id=auth_session.id,
                user_id=user.id,
                token_hash=self.hash_opaque_token(new_raw_refresh),
                family_id=token_row.family_id,
                expires_at=auth_session.expires_at,
                created_at=now,
            )
        )
        auth_session.last_active_at = now
        await db_session.flush()

        # Preserve session's existing `amr` and `mfa_verified_at`; token refresh NEVER resets MFA freshness.
        session_amr = list(auth_session.amr or ["pwd"])
        session_mfa_ts = auth_session.mfa_verified_at if "mfa" in session_amr else None
        access_token = self._mint_access_token(
            user,
            auth_session,
            amr=session_amr,
            mfa_verified_at=session_mfa_ts,
        )
        return RefreshResponse(
            access_token=access_token,
            refresh_token=new_raw_refresh,
            expires_in=self._settings.AUTH_ACCESS_TOKEN_TTL_SECONDS,
        )

    async def revoke_session(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        user_id: UUID,
        session_id: UUID,
        reason: str = "logout",
        correlation_id: str | None = None,
    ) -> None:
        """Revoke an owned session in DB and fail-closed Redis revocation store."""
        auth_session = await db_session.scalar(
            select(Session)
            .where(Session.id == session_id, Session.user_id == user_id)
            .with_for_update()
        )
        if auth_session is None:
            raise NotFoundException("Session not found.")

        now = datetime.now(UTC)
        if auth_session.revoked_at is None:
            auth_session.revoked_at = now
            auth_session.revocation_reason = reason
            tokens = list(
                (
                    await db_session.scalars(
                        select(RefreshToken)
                        .where(RefreshToken.session_id == session_id, RefreshToken.revoked_at.is_(None))
                        .with_for_update()
                    )
                ).all()
            )
            for tok in tokens:
                tok.revoked_at = now

            db_session.add(
                build_outbox_record(
                    AuthOutboxEvent,
                    event_name="auth.session.revoked.v1",
                    correlation_id=correlation_id,
                    payload={
                        "user_id": str(user_id),
                        "session_id": str(session_id),
                        "reason": reason,
                    },
                )
            )
            await db_session.flush()

        await revoke_session_in_redis(
            redis_manager,
            session_id=session_id,
            ttl_seconds=self._settings.AUTH_ACCESS_TOKEN_TTL_SECONDS,
        )

    async def revoke_all_user_sessions(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        user_id: UUID,
        exclude_session_id: UUID | None = None,
        reason: str = "logout_all",
        correlation_id: str | None = None,
    ) -> int:
        """Revoke all active sessions for a user and write revocations to Redis."""
        stmt = select(Session).where(
            Session.user_id == user_id,
            Session.revoked_at.is_(None),
        )
        if exclude_session_id is not None:
            stmt = stmt.where(Session.id != exclude_session_id)
        sessions = list((await db_session.scalars(stmt.with_for_update())).all())
        now = datetime.now(UTC)

        session_ids = [s.id for s in sessions]
        for s in sessions:
            s.revoked_at = now
            s.revocation_reason = reason

        if session_ids:
            tokens = list(
                (
                    await db_session.scalars(
                        select(RefreshToken)
                        .where(
                            RefreshToken.session_id.in_(session_ids),
                            RefreshToken.revoked_at.is_(None),
                        )
                        .with_for_update()
                    )
                ).all()
            )
            for tok in tokens:
                tok.revoked_at = now

            for sid in session_ids:
                await revoke_session_in_redis(
                    redis_manager,
                    session_id=sid,
                    ttl_seconds=self._settings.AUTH_ACCESS_TOKEN_TTL_SECONDS,
                )

            db_session.add(
                build_outbox_record(
                    AuthOutboxEvent,
                    event_name="auth.session.revoked.v1",
                    correlation_id=correlation_id,
                    payload={
                        "user_id": str(user_id),
                        "revoked_count": len(session_ids),
                        "reason": reason,
                    },
                )
            )
            await db_session.flush()

        return len(session_ids)

    async def get_current_user(
        self,
        db_session: AsyncSession,
        *,
        user_id: UUID,
        session_id: UUID | None,
    ) -> UserPublic:
        user = await db_session.scalar(
            select(User).where(User.id == user_id, User.deleted_at.is_(None))
        )
        if user is None:
            raise UnauthenticatedException("Authenticated identity no longer exists.")
        return self._to_user_public(user, session_id=session_id)

    async def list_user_sessions(
        self,
        db_session: AsyncSession,
        *,
        user_id: UUID,
        current_session_id: UUID | None,
    ) -> list[SessionPublic]:
        now = datetime.now(UTC)
        rows = list(
            (
                await db_session.scalars(
                    select(Session)
                    .where(
                        Session.user_id == user_id,
                        Session.revoked_at.is_(None),
                        Session.expires_at > now,
                    )
                    .order_by(Session.last_active_at.desc())
                )
            ).all()
        )
        return [
            SessionPublic(
                id=row.id,
                device_name=row.device_name,
                last_active_at=row.last_active_at,
                created_at=row.created_at,
                expires_at=row.expires_at,
                is_current=(row.id == current_session_id),
            )
            for row in rows
        ]

    async def change_password(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        user_id: UUID,
        current_session_id: UUID | None,
        current_password: str,
        new_password: str,
        correlation_id: str | None = None,
    ) -> None:
        """Verify current password, update hash, keep current session, revoke other sessions."""
        user = await db_session.scalar(
            select(User).where(User.id == user_id, User.deleted_at.is_(None)).with_for_update()
        )
        cred = await db_session.scalar(
            select(UserCredential).where(UserCredential.user_id == user_id).with_for_update()
        )
        if user is None or cred is None or not self.verify_password(cred.password_hash, current_password):
            raise InvalidCredentialsException("Current password is incorrect.")

        cred.password_hash = self.hash_password(new_password)
        cred.password_updated_at = datetime.now(UTC)
        cred.password_version += 1
        user.must_change_password = False
        user.auth_version += 1

        await self.revoke_all_user_sessions(
            db_session,
            redis_manager,
            user_id=user.id,
            exclude_session_id=current_session_id,
            reason="password_changed",
            correlation_id=correlation_id,
        )
        db_session.add(
            build_outbox_record(
                AuthOutboxEvent,
                event_name="auth.password.changed.v1",
                correlation_id=correlation_id,
                payload={"user_id": str(user.id), "method": "change"},
            )
        )
        await db_session.flush()

    async def request_password_reset(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        email: str,
        client_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> PasswordForgotResponse:
        """Create hashed reset token + encrypted notification payload in transactional outbox."""
        normalized_email = email.strip().lower()
        await enforce_rate_limit(
            redis_manager,
            bucket_key=f"rl:pwd_forgot:ip:{client_ip or 'unknown'}",
            max_attempts=self._settings.AUTH_FORGOT_PASSWORD_RATE_LIMIT_MAX,
            window_seconds=self._settings.AUTH_FORGOT_PASSWORD_RATE_LIMIT_WINDOW_SECONDS,
        )
        await enforce_rate_limit(
            redis_manager,
            bucket_key=f"rl:pwd_forgot:email:{self.hash_opaque_token(normalized_email)}",
            max_attempts=self._settings.AUTH_FORGOT_PASSWORD_RATE_LIMIT_MAX,
            window_seconds=self._settings.AUTH_FORGOT_PASSWORD_RATE_LIMIT_WINDOW_SECONDS,
        )

        user = await db_session.scalar(
            select(User).where(func.lower(User.email) == normalized_email, User.deleted_at.is_(None))
        )
        if user is not None and user.status not in {AccountStatus.SUSPENDED, AccountStatus.DEACTIVATED}:
            now = datetime.now(UTC)
            raw_token = self.generate_opaque_token()
            expires_at = now + timedelta(seconds=self._settings.AUTH_PASSWORD_RESET_TTL_SECONDS)
            db_session.add(
                PasswordResetToken(
                    user_id=user.id,
                    token_hash=self.hash_opaque_token(raw_token),
                    expires_at=expires_at,
                    requested_ip=client_ip,
                    created_at=now,
                )
            )
            assert self._settings.AUTH_OUTBOX_ENCRYPTION_KEY is not None
            reset_url = f"{self._settings.AUTH_PASSWORD_RESET_BASE_URL}?token={raw_token}"
            encrypted_delivery = encrypt_outbox_payload(
                {
                    "destination_email": user.email,
                    "reset_url": reset_url,
                    "expires_at": expires_at.isoformat(),
                    "template": "password_reset",
                    "locale": "en",
                },
                key_b64=self._settings.AUTH_OUTBOX_ENCRYPTION_KEY,
                enc_kid=self._settings.AUTH_OUTBOX_ENCRYPTION_KID,
            )
            db_session.add(
                build_outbox_record(
                    AuthOutboxEvent,
                    event_name="auth.password.reset_requested.v1",
                    correlation_id=correlation_id,
                    payload={
                        "user_id": str(user.id),
                        "encrypted_delivery": encrypted_delivery,
                    },
                )
            )
            await db_session.flush()

        return PasswordForgotResponse()

    async def reset_password(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        raw_token: str,
        new_password: str,
        correlation_id: str | None = None,
    ) -> None:
        """Validate single-use reset token, update password, and revoke all sessions."""
        token_hash = self.hash_opaque_token(raw_token)
        token_row = await db_session.scalar(
            select(PasswordResetToken)
            .where(PasswordResetToken.token_hash == token_hash)
            .with_for_update()
        )
        now = datetime.now(UTC)
        if token_row is None or token_row.used_at is not None or token_row.expires_at <= now:
            raise ValidationException(
                "Invalid or expired password reset token.",
                status_code=400,
                error_code="INVALID_RESET_TOKEN",
            )

        user = await db_session.scalar(
            select(User)
            .where(User.id == token_row.user_id, User.deleted_at.is_(None))
            .with_for_update()
        )
        if user is None or user.status in {AccountStatus.SUSPENDED, AccountStatus.DEACTIVATED}:
            raise ValidationException(
                "Invalid or expired password reset token.",
                status_code=400,
                error_code="INVALID_RESET_TOKEN",
            )

        new_hash = self.hash_password(new_password)
        cred = await db_session.scalar(
            select(UserCredential).where(UserCredential.user_id == user.id).with_for_update()
        )
        if cred is None:
            db_session.add(
                UserCredential(
                    user_id=user.id,
                    password_hash=new_hash,
                    password_updated_at=now,
                )
            )
        else:
            cred.password_hash = new_hash
            cred.password_updated_at = now
            cred.password_version += 1

        token_row.used_at = now
        user.must_change_password = False
        user.auth_version += 1
        user.failed_login_attempts = 0
        user.locked_until = None
        if user.status in {AccountStatus.LOCKED, AccountStatus.PENDING_VERIFICATION}:
            user.status = AccountStatus.ACTIVE

        await self.revoke_all_user_sessions(
            db_session,
            redis_manager,
            user_id=user.id,
            reason="password_reset",
            correlation_id=correlation_id,
        )
        db_session.add(
            build_outbox_record(
                AuthOutboxEvent,
                event_name="auth.password.changed.v1",
                correlation_id=correlation_id,
                payload={"user_id": str(user.id), "method": "reset"},
            )
        )
        await db_session.flush()

    async def unlock_user(
        self,
        db_session: AsyncSession,
        *,
        user_id: UUID,
        actor_service: str,
        actor_user_id: UUID | None,
        reason: str,
        correlation_id: str | None = None,
    ) -> UserPublic:
        """Unlock a locked user account via an authorized internal service."""
        user = await db_session.scalar(
            select(User).where(User.id == user_id, User.deleted_at.is_(None)).with_for_update()
        )
        if user is None:
            raise NotFoundException("User not found.")

        previous_status = user.status.value
        user.failed_login_attempts = 0
        user.last_failed_login_at = None
        user.locked_until = None
        if user.status == AccountStatus.LOCKED:
            user.status = AccountStatus.ACTIVE

        db_session.add(
            build_outbox_record(
                AuthOutboxEvent,
                event_name="auth.user.status_changed.v1",
                correlation_id=correlation_id,
                payload={
                    "user_id": str(user.id),
                    "previous_status": previous_status,
                    "new_status": user.status.value,
                    "reason": reason,
                    "actor_service": actor_service,
                    "actor_user_id": str(actor_user_id) if actor_user_id else None,
                },
            )
        )
        await db_session.flush()
        return self._to_user_public(user)

    # ------------------------------------------------------------------
    # Interactive TOTP MFA Enrollment, Challenges & Step-Up Verification
    # ------------------------------------------------------------------

    def _mfa_encryption_key(self) -> str:
        key = self._settings.AUTH_MFA_ENCRYPTION_KEY or self._settings.AUTH_OUTBOX_ENCRYPTION_KEY
        if not key:
            raise ValidationException("MFA encryption key is not configured.")
        return key

    async def enroll_mfa(
        self,
        db_session: AsyncSession,
        *,
        user_id: UUID,
        label: str,
        correlation_id: str | None = None,
    ) -> MfaEnrollResponse:
        """Initiate TOTP enrollment with AES-256-GCM AAD-bound secret storage."""
        user = await db_session.scalar(
            select(User).where(User.id == user_id, User.deleted_at.is_(None)).with_for_update()
        )
        if user is None or user.status != AccountStatus.ACTIVE:
            raise UnauthenticatedException("Active user account required for MFA enrollment.")

        existing_active = await db_session.scalar(
            select(UserMfaFactor).where(
                UserMfaFactor.user_id == user_id,
                UserMfaFactor.factor_type == "totp",
                UserMfaFactor.status == MfaFactorStatus.ACTIVE,
            )
        )
        if existing_active is not None:
            raise ConflictException(
                "An active TOTP factor is already enrolled for this account.",
                error_code="MFA_ALREADY_ENROLLED",
            )

        factor_id = uuid4()
        secret_bytes = generate_totp_secret()
        encrypted = encrypt_aead_secret(
            secret_bytes,
            key_b64=self._mfa_encryption_key(),
            enc_kid=self._settings.AUTH_MFA_ENCRYPTION_KID,
            aad_context=f"{user_id}:{factor_id}",
        )
        factor = UserMfaFactor(
            id=factor_id,
            user_id=user_id,
            factor_type="totp",
            label=label.strip(),
            status=MfaFactorStatus.PENDING_CONFIRMATION,
            encrypted_secret=encrypted,
        )
        db_session.add(factor)
        db_session.add(
            build_outbox_record(
                AuthOutboxEvent,
                event_name="auth.mfa.enrollment_initiated.v1",
                correlation_id=correlation_id,
                payload={"user_id": str(user_id), "factor_id": str(factor_id), "factor_type": "totp"},
            )
        )
        await db_session.flush()
        uri = build_totp_provisioning_uri(secret_bytes, account_name=user.email, issuer="UHMS")
        return MfaEnrollResponse(
            factor_id=factor.id,
            factor_type=factor.factor_type,
            label=factor.label,
            status=factor.status.value,
            otpauth_uri=uri,
        )

    async def confirm_mfa_enrollment(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        user_id: UUID,
        factor_id: UUID,
        code: str,
        correlation_id: str | None = None,
    ) -> MfaEnrollConfirmResponse:
        """Verify first TOTP code, activate the factor, and generate single-use recovery codes."""
        await enforce_rate_limit(
            redis_manager,
            bucket_key=f"rl:auth:mfa:confirm:{user_id}",
            max_attempts=self._settings.AUTH_MFA_RATE_LIMIT_MAX,
            window_seconds=self._settings.AUTH_MFA_RATE_LIMIT_WINDOW_SECONDS,
        )
        await db_session.scalar(select(User).where(User.id == user_id).with_for_update())
        active_existing = await db_session.scalar(
            select(UserMfaFactor).where(
                UserMfaFactor.user_id == user_id,
                UserMfaFactor.status == MfaFactorStatus.ACTIVE,
            )
        )
        if active_existing is not None:
            raise ConflictException(
                "An active MFA factor is already enrolled for this user.",
                error_code="MFA_ALREADY_ENROLLED",
            )
        factor = await db_session.scalar(
            select(UserMfaFactor)
            .where(UserMfaFactor.id == factor_id, UserMfaFactor.user_id == user_id)
            .with_for_update()
        )
        if factor is None or factor.status != MfaFactorStatus.PENDING_CONFIRMATION:
            raise NotFoundException("Pending MFA factor not found.")

        key_b64 = self._mfa_encryption_key()
        secret_bytes = decrypt_aead_secret(
            factor.encrypted_secret,
            key_b64=key_b64,
            aad_context=f"{user_id}:{factor.id}",
        )
        matched_step = verify_totp_code(secret_bytes, code)
        if matched_step is None:
            raise InvalidCredentialsException("Invalid TOTP verification code.")

        now = datetime.now(UTC)
        factor.status = MfaFactorStatus.ACTIVE
        factor.last_used_time_step = matched_step
        factor.confirmed_at = now

        raw_codes: list[str] = []
        for _ in range(8):
            raw = f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
            raw_codes.append(raw)
            db_session.add(
                MfaRecoveryCode(
                    user_id=user_id,
                    factor_id=factor.id,
                    code_hash=hash_recovery_code(raw, key_b64=key_b64),
                )
            )

        db_session.add(
            build_outbox_record(
                AuthOutboxEvent,
                event_name="auth.mfa.enrolled.v1",
                correlation_id=correlation_id,
                payload={"user_id": str(user_id), "factor_id": str(factor.id), "factor_type": "totp"},
            )
        )
        await db_session.flush()
        return MfaEnrollConfirmResponse(
            factor_id=factor.id,
            status=factor.status.value,
            recovery_codes=raw_codes,
        )

    async def create_mfa_challenge(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        user_id: UUID,
        session_id: UUID,
        purpose: str = "step_up",
    ) -> MfaChallengeResponse:
        """Issue a short-lived single-use MFA challenge bound to the authenticated session."""
        await enforce_rate_limit(
            redis_manager,
            bucket_key=f"rl:auth:mfa:challenge:{user_id}",
            max_attempts=self._settings.AUTH_MFA_RATE_LIMIT_MAX,
            window_seconds=self._settings.AUTH_MFA_RATE_LIMIT_WINDOW_SECONDS,
        )
        active_factor = await db_session.scalar(
            select(UserMfaFactor).where(
                UserMfaFactor.user_id == user_id,
                UserMfaFactor.status == MfaFactorStatus.ACTIVE,
            )
        )
        if active_factor is None:
            raise ForbiddenException(
                "No active MFA factor is enrolled for this account.",
                error_code="MFA_NOT_ENROLLED",
            )

        ttl = self._settings.AUTH_MFA_CHALLENGE_TTL_SECONDS
        now = datetime.now(UTC)
        challenge = MfaChallenge(
            user_id=user_id,
            session_id=session_id,
            purpose=purpose,
            expires_at=now + timedelta(seconds=ttl),
        )
        db_session.add(challenge)
        await db_session.flush()
        return MfaChallengeResponse(challenge_id=challenge.id, purpose=challenge.purpose, expires_in=ttl)

    async def verify_mfa_challenge(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        user_id: UUID,
        session_id: UUID,
        challenge_id: UUID,
        code: str | None = None,
        recovery_code: str | None = None,
        correlation_id: str | None = None,
    ) -> MfaVerifyResponse:
        """Verify MFA proof once, prevent same-window TOTP replay, and stamp session `mfa_verified_at`."""
        await enforce_rate_limit(
            redis_manager,
            bucket_key=f"rl:auth:mfa:verify:{user_id}",
            max_attempts=self._settings.AUTH_MFA_RATE_LIMIT_MAX,
            window_seconds=self._settings.AUTH_MFA_RATE_LIMIT_WINDOW_SECONDS,
        )

        challenge = await db_session.scalar(
            select(MfaChallenge)
            .where(MfaChallenge.id == challenge_id, MfaChallenge.user_id == user_id)
            .with_for_update()
        )
        now = datetime.now(UTC)
        if challenge is None or challenge.consumed_at is not None or challenge.expires_at <= now:
            raise UnauthenticatedException("Invalid, expired, or already used MFA challenge.")
        if challenge.session_id is not None and challenge.session_id != session_id:
            raise ForbiddenException("MFA challenge is not bound to this session.", error_code="MFA_SESSION_MISMATCH")
        if challenge.attempts >= challenge.max_attempts:
            raise UnauthenticatedException("MFA challenge maximum attempts exceeded.")

        factor = await db_session.scalar(
            select(UserMfaFactor)
            .where(
                UserMfaFactor.user_id == user_id,
                UserMfaFactor.status == MfaFactorStatus.ACTIVE,
            )
            .with_for_update()
        )
        if factor is None:
            raise ForbiddenException("No active MFA factor is enrolled.", error_code="MFA_NOT_ENROLLED")

        key_b64 = self._mfa_encryption_key()
        verified = False
        if code:
            secret_bytes = decrypt_aead_secret(
                factor.encrypted_secret,
                key_b64=key_b64,
                aad_context=f"{user_id}:{factor.id}",
            )
            matched_step = verify_totp_code(secret_bytes, code)
            if matched_step is not None:
                if factor.last_used_time_step is not None and matched_step <= factor.last_used_time_step:
                    challenge.attempts += 1
                    await db_session.commit()
                    raise UnauthenticatedException("TOTP code already used in this time window.")
                factor.last_used_time_step = matched_step
                verified = True
        elif recovery_code:
            digest = hash_recovery_code(recovery_code, key_b64=key_b64)
            rec = await db_session.scalar(
                select(MfaRecoveryCode)
                .where(
                    MfaRecoveryCode.user_id == user_id,
                    MfaRecoveryCode.factor_id == factor.id,
                    MfaRecoveryCode.code_hash == digest,
                    MfaRecoveryCode.used_at.is_(None),
                )
                .with_for_update()
            )
            if rec is not None:
                rec.used_at = now
                verified = True

        if not verified:
            challenge.attempts += 1
            await db_session.commit()
            raise InvalidCredentialsException("Invalid MFA verification code.")

        challenge.consumed_at = now
        auth_session = await db_session.scalar(
            select(Session)
            .where(Session.id == session_id, Session.user_id == user_id)
            .with_for_update()
        )
        user = await db_session.scalar(
            select(User).where(User.id == user_id, User.deleted_at.is_(None))
        )
        if (
            auth_session is None
            or auth_session.revoked_at is not None
            or auth_session.expires_at <= now
            or user is None
            or user.status != AccountStatus.ACTIVE
        ):
            raise UnauthenticatedException("Session is no longer active.")

        auth_session.amr = ["pwd", "mfa"]
        auth_session.mfa_verified_at = now
        auth_session.last_active_at = now

        db_session.add(
            build_outbox_record(
                AuthOutboxEvent,
                event_name="auth.mfa.verified.v1",
                correlation_id=correlation_id,
                payload={
                    "user_id": str(user_id),
                    "session_id": str(session_id),
                    "purpose": challenge.purpose,
                    "mfa_verified_at": int(now.timestamp()),
                },
            )
        )
        await db_session.flush()

        access_token = self._mint_access_token(
            user,
            auth_session,
            amr=["pwd", "mfa"],
            mfa_verified_at=now,
        )
        return MfaVerifyResponse(
            access_token=access_token,
            expires_in=self._settings.AUTH_ACCESS_TOKEN_TTL_SECONDS,
            amr=["pwd", "mfa"],
            mfa_verified_at=int(now.timestamp()),
        )

    async def list_mfa_factors(self, db_session: AsyncSession, *, user_id: UUID) -> list[MfaFactorPublic]:
        rows = list(
            (
                await db_session.scalars(
                    select(UserMfaFactor)
                    .where(
                        UserMfaFactor.user_id == user_id,
                        UserMfaFactor.status != MfaFactorStatus.REVOKED,
                    )
                    .order_by(UserMfaFactor.created_at.asc())
                )
            ).all()
        )
        return [
            MfaFactorPublic(
                id=row.id,
                factor_type=row.factor_type,
                label=row.label,
                status=row.status.value,
                confirmed_at=row.confirmed_at,
                created_at=row.created_at,
            )
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Internal Identity Lookup & Operator Status Coordination
    # ------------------------------------------------------------------

    async def lookup_user_internal(
        self,
        db_session: AsyncSession,
        *,
        email: str | None = None,
        user_id: UUID | None = None,
    ) -> UserPublic:
        if user_id is not None:
            user = await db_session.scalar(
                select(User).where(User.id == user_id, User.deleted_at.is_(None))
            )
        elif email is not None:
            cleaned = email.strip().lower()
            user = await db_session.scalar(
                select(User).where(func.lower(User.email) == cleaned, User.deleted_at.is_(None))
            )
        else:
            raise ValidationException("Either 'email' or 'user_id' query parameter is required.")

        if user is None:
            raise NotFoundException("User identity not found.", error_code="AUTH_USER_NOT_FOUND")
        return self._to_user_public(user)

    async def update_user_status_internal(
        self,
        db_session: AsyncSession,
        redis_manager: RedisManager | None,
        *,
        user_id: UUID,
        payload: InternalUserStatusUpdateRequest,
        caller_service: str,
        actor_user_id: UUID | None,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ) -> UserPublic:
        """Update global account status and revoke active sessions when suspended/deactivated."""
        if idempotency_key:
            idem_event_id = uuid5(_PROVISION_IDEMPOTENCY_NS, f"status:{user_id}:{payload.status}:{idempotency_key}")
            existing = await db_session.get(AuthProcessedEvent, idem_event_id)
            if existing is not None:
                user_existing = await db_session.scalar(
                    select(User).where(User.id == user_id, User.deleted_at.is_(None))
                )
                if user_existing is not None:
                    return self._to_user_public(user_existing)

        user = await db_session.scalar(
            select(User).where(User.id == user_id, User.deleted_at.is_(None)).with_for_update()
        )
        if user is None:
            raise NotFoundException("User not found.", error_code="AUTH_USER_NOT_FOUND")

        target_status = AccountStatus(payload.status)
        previous_status = user.status.value
        if user.status != target_status:
            user.status = target_status
            user.auth_version += 1
            if target_status == AccountStatus.ACTIVE:
                user.failed_login_attempts = 0
                user.last_failed_login_at = None
                user.locked_until = None
            elif target_status in (AccountStatus.SUSPENDED, AccountStatus.DEACTIVATED):
                await self.revoke_all_user_sessions(
                    db_session,
                    redis_manager,
                    user_id=user.id,
                    reason=f"internal_{target_status.value}",
                    correlation_id=correlation_id,
                )

            db_session.add(
                build_outbox_record(
                    AuthOutboxEvent,
                    event_name="auth.user.status_changed.v1",
                    correlation_id=correlation_id,
                    payload={
                        "user_id": str(user.id),
                        "previous_status": previous_status,
                        "new_status": target_status.value,
                        "reason": payload.reason,
                        "actor_service": caller_service,
                        "actor_user_id": str(actor_user_id) if actor_user_id else None,
                    },
                )
            )

        if idempotency_key:
            idem_event_id = uuid5(_PROVISION_IDEMPOTENCY_NS, f"status:{user_id}:{payload.status}:{idempotency_key}")
            db_session.add(
                AuthProcessedEvent(
                    event_id=idem_event_id,
                    event_name=f"auth.internal.status:{user.id}:{target_status.value}",
                )
            )

        await db_session.flush()
        return self._to_user_public(user)
