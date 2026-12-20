"""Unit tests for Auth password policy, Argon2id hashing, JWKS, and config validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from common.exceptions import ValidationException
from common.logging import REDACTED_VALUE, redact_sensitive_data
from services.auth.config import AuthSettings
from services.auth.service import AuthService

pytestmark = pytest.mark.unit


def _auth_test_settings() -> AuthSettings:
    return AuthSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_USER="svc_auth",
        POSTGRES_PASSWORD="test-password",
        POSTGRES_DB="uhms",
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
    )


def test_auth_production_requires_explicit_signing_and_encryption_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in (
        "AUTH_JWT_PRIVATE_KEY_PEM",
        "AUTH_OUTBOX_ENCRYPTION_KEY",
        "SERVICE_PUBLIC_KEYS_JSON",
    ):
        monkeypatch.delenv(var, raising=False)

    with pytest.raises(ValidationError):
        AuthSettings(
            _env_file=None,
            APP_ENV="production",
            DEBUG=False,
            POSTGRES_USER="svc_auth",
            POSTGRES_PASSWORD="StrongPassword!123",
            POSTGRES_DB="uhms",
            RABBITMQ_ENABLED=False,
            CORS_ORIGINS=["https://uhms.example.com"],
        )


def test_password_policy_and_argon2id_dummy_verification() -> None:
    svc = AuthService(_auth_test_settings())

    for weak in ("short1!", "NoNumbersOrSymbolsHere", "alllowercase123!", "password1234", "A" * 129):
        with pytest.raises(ValidationException):
            svc.validate_password_policy(weak)

    strong = "Clinical!Auth#2026"
    hashed = svc.hash_password(strong)
    assert hashed.startswith("$argon2id$")
    assert svc.verify_password(hashed, strong) is True
    assert svc.verify_password(hashed, "Wrong!Pass#2026") is False
    # Constant-time missing user path must return False without raising
    assert svc.verify_password(None, strong) is False


def test_jwks_exposes_only_public_okp_ed25519_key() -> None:
    svc = AuthService(_auth_test_settings())
    jwks = svc.get_jwks()
    assert len(jwks["keys"]) == 1
    jwk = jwks["keys"][0]
    assert jwk["kty"] == "OKP"
    assert jwk["crv"] == "Ed25519"
    assert jwk["alg"] == "EdDSA"
    assert "d" not in jwk  # never expose private key material


def test_auth_sensitive_fields_are_redacted_in_logs() -> None:
    sanitized = redact_sensitive_data(
        {
            "password_hash": "$argon2id$...",
            "reset_token": "raw-token",
            "ciphertext": "secret-blob",
            "user_id": "1234",
        }
    )
    assert sanitized["password_hash"] == REDACTED_VALUE
    assert sanitized["reset_token"] == REDACTED_VALUE
    assert sanitized["ciphertext"] == REDACTED_VALUE
    assert sanitized["user_id"] == "1234"
