"""Unit tests for Tenant Management (`tenant`) configuration, JWKS, lifecycle, and context crypto."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
import pytest
from pydantic import ValidationError

from common.exceptions import ForbiddenException, ServiceUnavailableException, UnauthenticatedException
from common.security import (
    JWKSKeyStore,
    encode_eddsa_jwt,
    generate_ed25519_keypair,
    load_ed25519_private_key,
    mint_tenant_context_token,
    validate_tenant_context_token,
)
from services.tenant.config import TenantSettings
from services.tenant.service import TenantService
from shared.context import ActorContext


class _FakeRedisClient:
    def __init__(self, store: dict[str, str]) -> None:
        self.store = store

    async def mget(self, keys: list[str]) -> list[str | None]:
        return [self.store.get(k) for k in keys]

    async def setex(self, key: str, ttl: int, value: str) -> bool:
        self.store[key] = value
        return True

    async def delete(self, *keys: str) -> int:
        removed = 0
        for key in keys:
            if key in self.store:
                del self.store[key]
                removed += 1
        return removed


class _FakeRedisManager:
    def __init__(self, *, enabled: bool = True, available: bool = True) -> None:
        self.enabled = enabled
        self._available = available
        self.store: dict[str, str] = {}

    def get_client(self) -> _FakeRedisClient | None:
        return _FakeRedisClient(self.store) if self._available else None


def _tenant_test_settings() -> TenantSettings:
    priv, _ = generate_ed25519_keypair()
    return TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_USER="svc_tenant_runtime",
        POSTGRES_PASSWORD="test-password",
        TENANT_RUNTIME_DB_USER="svc_tenant_runtime",
        TENANT_RUNTIME_DB_PASSWORD="runtime-test-password",
        TENANT_INTERNAL_DB_USER="svc_tenant_internal",
        TENANT_INTERNAL_DB_PASSWORD="internal-test-password",
        POSTGRES_DB="uhms",
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
        TENANT_JWT_PRIVATE_KEY_PEM=priv,
    )


def test_tenant_settings_pinning_and_production_requirements(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SERVICE_NAME", "base")
    monkeypatch.setenv("POSTGRES_SCHEMA", "base")
    cfg = _tenant_test_settings()
    assert cfg.SERVICE_NAME == "tenant"
    assert cfg.POSTGRES_SCHEMA == "tenant"
    assert cfg.runtime_db_settings().POSTGRES_USER == "svc_tenant_runtime"
    assert cfg.internal_db_settings().POSTGRES_USER == "svc_tenant_internal"

    with pytest.raises(ValidationError):
        TenantSettings(
            _env_file=None,
            APP_ENV="testing",
            POSTGRES_USER="svc_tenant_runtime",
            POSTGRES_PASSWORD="test-password",
            TENANT_RUNTIME_DB_USER="same_role",
            TENANT_INTERNAL_DB_USER="same_role",
            POSTGRES_DB="uhms",
            REDIS_ENABLED=False,
            RABBITMQ_ENABLED=False,
        )

    for var in (
        "TENANT_JWT_PRIVATE_KEY_PEM",
        "SERVICE_PUBLIC_KEYS_JSON",
        "TENANT_RUNTIME_DB_PASSWORD",
        "TENANT_INTERNAL_DB_PASSWORD",
    ):
        monkeypatch.delenv(var, raising=False)

    with pytest.raises(ValidationError):
        TenantSettings(
            _env_file=None,
            APP_ENV="production",
            DEBUG=False,
            POSTGRES_USER="svc_tenant_runtime",
            POSTGRES_PASSWORD="StrongPassword!123",
            POSTGRES_DB="uhms",
            RABBITMQ_ENABLED=False,
            CORS_ORIGINS=["https://uhms.example.com"],
        )


def test_tenant_jwks_exposes_public_okp_keys_with_rotation() -> None:
    priv1, _ = generate_ed25519_keypair()
    _, pub2 = generate_ed25519_keypair()
    cfg = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_USER="svc_tenant_runtime",
        POSTGRES_PASSWORD="test-password",
        POSTGRES_DB="uhms",
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
        TENANT_JWT_PRIVATE_KEY_PEM=priv1,
        TENANT_JWT_KEY_ID="tenant-k1",
        TENANT_JWT_PUBLIC_KEYS_JSON=f'{{"tenant-k2": {pub2!r}}}'.replace("'", '"'),
    )
    svc = TenantService(cfg)
    jwks = svc.get_jwks()
    assert len(jwks["keys"]) == 2
    for key in jwks["keys"]:
        assert key["kty"] == "OKP"
        assert key["crv"] == "Ed25519"
        assert key["alg"] == "EdDSA"
        assert "d" not in key


async def test_tenant_context_token_binding_version_and_fail_closed_redis() -> None:
    priv_pem, _ = generate_ed25519_keypair()
    priv = load_ed25519_private_key(priv_pem)
    store = JWKSKeyStore(static_keys={"tenant-ed25519-v1": priv.public_key()})

    user_id = uuid4()
    session_id = uuid4()
    tenant_id = uuid4()
    branch_id = uuid4()
    actor = ActorContext(user_id=user_id, session_id=session_id, actor_type="user")

    tok_v1, jti1 = mint_tenant_context_token(
        user_id=user_id,
        session_id=session_id,
        tenant_id=tenant_id,
        branch_id=branch_id,
        membership_version=1,
        hospital_version=1,
        branch_version=1,
        private_key=priv,
        kid="tenant-ed25519-v1",
    )

    redis_mgr = _FakeRedisManager()
    redis_mgr.store[f"tctx:issued:{jti1}"] = "active"
    redis_mgr.store[f"tctx:tenant_gate:{tenant_id}"] = "min_ver:1"
    redis_mgr.store[f"tctx:gate:{tenant_id}:{user_id}"] = "min_ver:1"
    redis_mgr.store[f"tctx:branch_gate:{branch_id}"] = "min_ver:1"
    verified = await validate_tenant_context_token(
        tok_v1,
        actor=actor,
        key_store=store,
        redis_manager=redis_mgr,  # type: ignore[arg-type]
    )
    assert verified.tenant_id == tenant_id
    assert verified.branch_id == branch_id

    # Cross-session binding mismatch rejected
    wrong_session_actor = ActorContext(user_id=user_id, session_id=uuid4(), actor_type="user")
    with pytest.raises(ForbiddenException) as exc_mismatch:
        await validate_tenant_context_token(
            tok_v1,
            actor=wrong_session_actor,
            key_store=store,
            redis_manager=redis_mgr,  # type: ignore[arg-type]
        )
    assert exc_mismatch.value.error_code == "TENANT_CONTEXT_MISMATCH"

    # Version bump invalidates v1 cleanly while v2 passes
    redis_mgr.store[f"tctx:gate:{tenant_id}:{user_id}"] = "min_ver:2"
    with pytest.raises(ForbiddenException) as exc_stale:
        await validate_tenant_context_token(
            tok_v1,
            actor=actor,
            key_store=store,
            redis_manager=redis_mgr,  # type: ignore[arg-type]
        )
    assert exc_stale.value.error_code == "TENANT_CONTEXT_STALE"

    tok_v2, jti2 = mint_tenant_context_token(
        user_id=user_id,
        session_id=session_id,
        tenant_id=tenant_id,
        branch_id=branch_id,
        membership_version=2,
        hospital_version=1,
        branch_version=1,
        private_key=priv,
        kid="tenant-ed25519-v1",
    )
    redis_mgr.store[f"tctx:issued:{jti2}"] = "active"
    verified_v2 = await validate_tenant_context_token(
        tok_v2,
        actor=actor,
        key_store=store,
        redis_manager=redis_mgr,  # type: ignore[arg-type]
    )
    assert verified_v2.tenant_id == tenant_id

    # Redis data loss fails closed when no authoritative_verifier is supplied
    empty_redis = _FakeRedisManager()
    with pytest.raises(ForbiddenException) as exc_unverified:
        await validate_tenant_context_token(
            tok_v2,
            actor=actor,
            key_store=store,
            redis_manager=empty_redis,  # type: ignore[arg-type]
        )
    assert exc_unverified.value.error_code == "TENANT_CONTEXT_UNVERIFIED"

    # Redis data loss invokes authoritative_verifier and reconstructs warm cache safely
    verifier_calls = 0

    async def _reconstruct_ok(**kwargs: object) -> None:
        nonlocal verifier_calls
        verifier_calls += 1
        assert kwargs["jti"] == jti2
        assert kwargs["membership_version"] == 2
        empty_redis.store[f"tctx:issued:{jti2}"] = "active"
        empty_redis.store[f"tctx:tenant_gate:{tenant_id}"] = "min_ver:1"
        empty_redis.store[f"tctx:gate:{tenant_id}:{user_id}"] = "min_ver:2"
        empty_redis.store[f"tctx:branch_gate:{branch_id}"] = "min_ver:1"

    recovered = await validate_tenant_context_token(
        tok_v2,
        actor=actor,
        key_store=store,
        redis_manager=empty_redis,  # type: ignore[arg-type]
        authoritative_verifier=_reconstruct_ok,
    )
    assert recovered.tenant_id == tenant_id
    assert verifier_calls == 1
    await validate_tenant_context_token(
        tok_v2,
        actor=actor,
        key_store=store,
        redis_manager=empty_redis,  # type: ignore[arg-type]
        authoritative_verifier=_reconstruct_ok,
    )
    assert verifier_calls == 1

    # Explicit JTI revocation
    redis_mgr.store[f"revoked:tctx:{jti1}"] = "1"
    redis_mgr.store.pop(f"tctx:gate:{tenant_id}:{user_id}")
    with pytest.raises(ForbiddenException) as exc_jti:
        await validate_tenant_context_token(
            tok_v1,
            actor=actor,
            key_store=store,
            redis_manager=redis_mgr,  # type: ignore[arg-type]
        )
    assert exc_jti.value.error_code == "TENANT_CONTEXT_REVOKED"

    # Redis outage must fail closed (503)
    down_redis = _FakeRedisManager(enabled=True, available=False)
    with pytest.raises(ServiceUnavailableException):
        await validate_tenant_context_token(
            tok_v2,
            actor=actor,
            key_store=store,
            redis_manager=down_redis,  # type: ignore[arg-type]
        )


async def test_tenant_context_negative_validation_and_corrupt_gates() -> None:
    priv_pem, _ = generate_ed25519_keypair()
    priv = load_ed25519_private_key(priv_pem)
    rogue_pem, _ = generate_ed25519_keypair()
    rogue_priv = load_ed25519_private_key(rogue_pem)
    store = JWKSKeyStore(static_keys={"tenant-ed25519-v1": priv.public_key()})

    user_id, session_id, tenant_id, branch_id = uuid4(), uuid4(), uuid4(), uuid4()
    actor = ActorContext(user_id=user_id, session_id=session_id, actor_type="user")
    redis_mgr = _FakeRedisManager()
    now = datetime.now(UTC)

    base_claims = {
        "iss": "uhms-tenant",
        "aud": "uhms-gateway",
        "sub": str(user_id),
        "sid": str(session_id),
        "tenant_id": str(tenant_id),
        "branch_id": str(branch_id),
        "ver": 1,
        "h_ver": 1,
        "b_ver": 1,
        "jti": str(uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=10)).timestamp()),
        "token_type": "tenant_context",
    }

    # 1. Malformed token & wrong alg (HS256) & unknown kid
    with pytest.raises(ForbiddenException):
        await validate_tenant_context_token("not-a-jwt", actor=actor, key_store=store, redis_manager=redis_mgr)  # type: ignore[arg-type]
    hs_tok = jwt.encode(base_claims, "shared-hmac-secret-32bytes-minimum!", algorithm="HS256", headers={"kid": "tenant-ed25519-v1"})
    with pytest.raises(ForbiddenException):
        await validate_tenant_context_token(hs_tok, actor=actor, key_store=store, redis_manager=redis_mgr)  # type: ignore[arg-type]
    unknown_kid_tok = encode_eddsa_jwt(base_claims, private_key=priv, kid="unknown-kid")
    with pytest.raises(UnauthenticatedException):
        await validate_tenant_context_token(unknown_kid_tok, actor=actor, key_store=store, redis_manager=redis_mgr)  # type: ignore[arg-type]

    # 2. Invalid signature, expired, future iat, wrong iss/aud/token_type, sub mismatch, ver<1
    for bad_tok in (
        encode_eddsa_jwt(base_claims, private_key=rogue_priv, kid="tenant-ed25519-v1"),
        encode_eddsa_jwt({**base_claims, "exp": int((now - timedelta(minutes=1)).timestamp())}, private_key=priv, kid="tenant-ed25519-v1"),
        encode_eddsa_jwt({**base_claims, "iat": int((now + timedelta(minutes=5)).timestamp())}, private_key=priv, kid="tenant-ed25519-v1"),
        encode_eddsa_jwt({**base_claims, "iss": "wrong-issuer"}, private_key=priv, kid="tenant-ed25519-v1"),
        encode_eddsa_jwt({**base_claims, "aud": "uhms-api"}, private_key=priv, kid="tenant-ed25519-v1"),
        encode_eddsa_jwt({**base_claims, "token_type": "access"}, private_key=priv, kid="tenant-ed25519-v1"),
        encode_eddsa_jwt({**base_claims, "sub": str(uuid4())}, private_key=priv, kid="tenant-ed25519-v1"),
        encode_eddsa_jwt({**base_claims, "ver": 0}, private_key=priv, kid="tenant-ed25519-v1"),
    ):
        with pytest.raises(ForbiddenException):
            await validate_tenant_context_token(bad_tok, actor=actor, key_store=store, redis_manager=redis_mgr)  # type: ignore[arg-type]

    valid_tok = encode_eddsa_jwt(base_claims, private_key=priv, kid="tenant-ed25519-v1")

    # 3. Redis tenant/branch min_ver, revoked, and malformed gate strings fail closed
    redis_mgr.store[f"tctx:tenant_gate:{tenant_id}"] = "min_ver:2"
    with pytest.raises(ForbiddenException) as exc_h_stale:
        await validate_tenant_context_token(valid_tok, actor=actor, key_store=store, redis_manager=redis_mgr)  # type: ignore[arg-type]
    assert exc_h_stale.value.error_code == "TENANT_CONTEXT_STALE"
    redis_mgr.store.pop(f"tctx:tenant_gate:{tenant_id}")

    redis_mgr.store[f"tctx:branch_gate:{branch_id}"] = "min_ver:2"
    with pytest.raises(ForbiddenException) as exc_b_stale:
        await validate_tenant_context_token(valid_tok, actor=actor, key_store=store, redis_manager=redis_mgr)  # type: ignore[arg-type]
    assert exc_b_stale.value.error_code == "TENANT_CONTEXT_STALE"
    redis_mgr.store[f"tctx:branch_gate:{branch_id}"] = "revoked"
    with pytest.raises(ForbiddenException):
        await validate_tenant_context_token(valid_tok, actor=actor, key_store=store, redis_manager=redis_mgr)  # type: ignore[arg-type]
    redis_mgr.store.pop(f"tctx:branch_gate:{branch_id}")

    redis_mgr.store[f"tctx:gate:{tenant_id}:{user_id}"] = "corrupt-gate-format"
    with pytest.raises(ForbiddenException):
        await validate_tenant_context_token(valid_tok, actor=actor, key_store=store, redis_manager=redis_mgr)  # type: ignore[arg-type]
