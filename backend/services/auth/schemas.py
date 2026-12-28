"""Pydantic v2 request and response schemas for the `auth` service."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator


class UserPublic(BaseModel):
    """Non-sensitive authenticated user representation."""

    id: UUID
    email: str
    username: str | None = None
    status: str
    email_verified_at: datetime | None = None
    phone_verified_at: datetime | None = None
    must_change_password: bool = False
    session_id: UUID | None = None


class InternalProvisionUserRequest(BaseModel):
    """Internal service request to provision a global UHMS identity."""

    email: EmailStr
    username: str | None = Field(default=None, min_length=3, max_length=64)
    phone_e164: str | None = Field(default=None, max_length=20)
    password: str | None = Field(default=None, min_length=12, max_length=128)
    require_verification: bool = False
    must_change_password: bool = False

    @field_validator("email")
    @classmethod
    def _normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("username")
    @classmethod
    def _normalize_username(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().lower()
        return cleaned or None


class InternalUnlockUserRequest(BaseModel):
    """Internal service request to unlock a locked user account."""

    reason: str = Field(min_length=3, max_length=255)


class LoginRequest(BaseModel):
    """Public login request payload."""

    identifier: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=512)
    device_name: str = Field(default="Unknown Device", min_length=1, max_length=120)


class TokenPairResponse(BaseModel):
    """Successful login response with EdDSA access token and opaque refresh token."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    session_id: UUID
    user: UserPublic


class RefreshRequest(BaseModel):
    """Refresh token rotation request."""

    refresh_token: str = Field(min_length=16, max_length=512)


class RefreshResponse(BaseModel):
    """Rotated token pair response."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class LogoutResponse(BaseModel):
    revoked: bool = True


class LogoutAllResponse(BaseModel):
    revoked_count: int


class SessionPublic(BaseModel):
    """User-facing active session metadata (omits raw IP/fingerprint)."""

    id: UUID
    device_name: str
    last_active_at: datetime
    created_at: datetime
    expires_at: datetime
    is_current: bool = False


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=512)
    new_password: str = Field(min_length=1, max_length=512)


class PasswordChangedResponse(BaseModel):
    changed: bool = True


class PasswordForgotRequest(BaseModel):
    email: EmailStr

    @field_validator("email")
    @classmethod
    def _normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class PasswordForgotResponse(BaseModel):
    message: str = "If an account exists, reset instructions have been queued."


class PasswordResetRequest(BaseModel):
    token: str = Field(min_length=16, max_length=512)
    new_password: str = Field(min_length=1, max_length=512)


class PasswordResetResponse(BaseModel):
    reset: bool = True


class MfaEnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(default="Authenticator App", min_length=2, max_length=64)


class MfaEnrollResponse(BaseModel):
    factor_id: UUID
    factor_type: str
    label: str
    status: str
    otpauth_uri: str


class MfaEnrollConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    factor_id: UUID
    code: str = Field(min_length=6, max_length=12)


class MfaEnrollConfirmResponse(BaseModel):
    factor_id: UUID
    status: str
    recovery_codes: list[str]


class MfaChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    purpose: Literal["login", "step_up"] = "step_up"


class MfaChallengeResponse(BaseModel):
    challenge_id: UUID
    purpose: str
    expires_in: int


class MfaVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge_id: UUID
    code: str | None = Field(default=None, min_length=6, max_length=12)
    recovery_code: str | None = Field(default=None, min_length=8, max_length=32)

    @model_validator(mode="after")
    def _require_exactly_one_proof(self) -> MfaVerifyRequest:
        has_code = bool(self.code and self.code.strip())
        has_recovery = bool(self.recovery_code and self.recovery_code.strip())
        if has_code == has_recovery:
            raise ValueError("Provide either 'code' or 'recovery_code'.")
        return self


class MfaVerifyResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    amr: list[str]
    mfa_verified_at: int


class MfaFactorPublic(BaseModel):
    id: UUID
    factor_type: str
    label: str
    status: str
    confirmed_at: datetime | None = None
    created_at: datetime


class InternalUserStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["active", "suspended", "deactivated"]
    reason: str = Field(min_length=3, max_length=255)
