"""Unit tests for Stage 1–5 Platform security, MFA crypto, Gateway routing, Entitlement PEP, and financials."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from cryptography.hazmat.primitives.hashes import SHA1
from fastapi.testclient import TestClient
from pydantic import ValidationError

from common.entitlements import EntitlementClient, entitlement_bundle_key, entitlement_version_key, killswitch_key
from common.exceptions import ForbiddenException, ServiceUnavailableException, UnauthenticatedException
from common.security import (
    ACTOR_ASSERTION_HEADER,
    RESERVED_INTERNAL_HEADERS,
    SERVICE_TOKEN_HEADER,
    TENANT_CONTEXT_HEADER,
    JWKSKeyStore,
    decrypt_aead_secret,
    encode_eddsa_jwt,
    encrypt_aead_secret,
    generate_aes256_key_b64,
    generate_ed25519_keypair,
    generate_totp_secret,
    hash_recovery_code,
    load_ed25519_private_key,
    load_ed25519_public_key,
    mint_actor_assertion,
    mint_tenant_context_token,
    validate_user_access_token,
    verify_actor_assertion,
    verify_totp_code,
)
from gateway.config import GatewaySettings
from gateway.main import create_gateway_app
from services.platform.config import PlatformSettings
from services.platform.service import _contains_secret_pattern, _round_minor_proration
from shared.context import ActorContext

pytestmark = pytest.mark.unit


def test_platform_settings_requires_distinct_roles_and_production_keys() -> None:
    with pytest.raises(ValidationError):
        PlatformSettings(
            _env_file=None,
            APP_ENV="testing",
            POSTGRES_USER="svc_platform_runtime",
            POSTGRES_PASSWORD="pw",
            POSTGRES_DB="uhms",
            PLATFORM_RUNTIME_DB_USER="same_role",
            PLATFORM_INTERNAL_DB_USER="same_role",
        )

    with pytest.raises(ValidationError):
        PlatformSettings(
            _env_file=None,
            APP_ENV="production",
            DEBUG=False,
            POSTGRES_USER="svc_platform_runtime",
            POSTGRES_PASSWORD="StrongPassword!123",
            POSTGRES_DB="uhms",
            CORS_ORIGINS=["https://uhms.example.com"],
            SERVICE_PRIVATE_KEY_PEM=None,
            SERVICE_PUBLIC_KEYS_JSON=None,
        )


def test_totp_aead_aad_binding_and_recovery_code_hashing() -> None:
    key_b64 = generate_aes256_key_b64()
    secret = generate_totp_secret()
    uid = uuid4()
    fid = uuid4()
    blob = encrypt_aead_secret(secret, key_b64=key_b64, enc_kid="mfa-enc-v1", aad_context=f"{uid}:{fid}")
    assert decrypt_aead_secret(blob, key_b64=key_b64, aad_context=f"{uid}:{fid}") == secret

    # Transplanting encrypted secret to another user/factor fails AEAD integrity check
    with pytest.raises(Exception):
        decrypt_aead_secret(blob, key_b64=key_b64, aad_context=f"{uuid4()}:{fid}")

    now_ts = int(time.time())
    code = TOTP(secret, 6, SHA1(), 30).generate(now_ts).decode("ascii")
    step = verify_totp_code(secret, code, now_ts=now_ts)
    assert step == now_ts // 30
    assert verify_totp_code(secret, "000000" if code != "000000" else "999999", now_ts=now_ts) is None

    h1 = hash_recovery_code("AB12-CD34-EF56", key_b64=key_b64)
    h2 = hash_recovery_code("ab12cd34ef56", key_b64=key_b64)
    assert h1 == h2 and len(h1) == 64


@pytest.mark.asyncio
async def test_mfa_verified_at_validation_and_actor_assertion_propagation() -> None:
    auth_priv_pem, auth_pub_pem = generate_ed25519_keypair()
    gw_priv_pem, gw_pub_pem = generate_ed25519_keypair()
    auth_priv = load_ed25519_private_key(auth_priv_pem)
    auth_pub = load_ed25519_public_key(auth_pub_pem)
    gw_priv = load_ed25519_private_key(gw_priv_pem)
    gw_pub = load_ed25519_public_key(gw_pub_pem)

    redis_mgr = MagicMock()
    redis_mgr.enabled = True
    redis_mgr.connect = AsyncMock()
    redis_mgr.close = AsyncMock()
    redis_mgr.dispose = AsyncMock()
    redis_mgr.client = MagicMock()
    redis_mgr.get_client = MagicMock(return_value=redis_mgr.client)
    redis_mgr.client.get = AsyncMock(return_value=None)
    redis_mgr.client.exists = AsyncMock(return_value=0)
    redis_mgr.client.setex = AsyncMock()
    store = JWKSKeyStore(static_keys={"auth-v1": auth_pub})

    now_ts = int(datetime.now(UTC).timestamp())
    uid = uuid4()
    sid = uuid4()
    valid_jwt = encode_eddsa_jwt(
        {
            "iss": "uhms-auth",
            "aud": "uhms-api",
            "sub": str(uid),
            "sid": str(sid),
            "jti": str(uuid4()),
            "iat": now_ts,
            "exp": now_ts + 300,
            "token_type": "access",
            "amr": ["pwd", "mfa"],
            "mfa_verified_at": now_ts - 10,
            "ver": 1,
        },
        private_key=auth_priv,
        kid="auth-v1",
    )
    actor = await validate_user_access_token(
        valid_jwt, key_store=store, redis_manager=redis_mgr, issuer="uhms-auth", audience="uhms-api"
    )
    assert actor.amr == ("pwd", "mfa")
    assert actor.mfa_verified_at == now_ts - 10

    # Future mfa_verified_at rejected as manipulated timestamp
    future_jwt = encode_eddsa_jwt(
        {
            "iss": "uhms-auth",
            "aud": "uhms-api",
            "sub": str(uid),
            "sid": str(sid),
            "jti": str(uuid4()),
            "iat": now_ts,
            "exp": now_ts + 300,
            "token_type": "access",
            "amr": ["pwd", "mfa"],
            "mfa_verified_at": now_ts + 3600,
            "ver": 1,
        },
        private_key=auth_priv,
        kid="auth-v1",
    )
    with pytest.raises(UnauthenticatedException):
        await validate_user_access_token(
            future_jwt, key_store=store, redis_manager=redis_mgr, issuer="uhms-auth", audience="uhms-api"
        )

    assertion = mint_actor_assertion(actor, target_service="platform", private_key=gw_priv, kid="gw-v1")
    verified = verify_actor_assertion(
        assertion,
        target_service="platform",
        public_keys={"gw-v1": gw_pub},
        expected_signer_service="gateway",
    )
    assert verified.mfa_verified_at == now_ts - 10
    assert "x-mfa-verified-at" in RESERVED_INTERNAL_HEADERS


def test_gateway_platform_routing_rejects_missing_mfa_and_tenant_context_and_blocks_internal() -> None:
    auth_priv_pem, auth_pub_pem = generate_ed25519_keypair()
    ten_priv_pem, ten_pub_pem = generate_ed25519_keypair()
    gw_priv_pem, _ = generate_ed25519_keypair()
    auth_priv = load_ed25519_private_key(auth_priv_pem)
    ten_priv = load_ed25519_private_key(ten_priv_pem)

    captured_headers: dict[str, str] = {}

    async def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal captured_headers
        captured_headers = dict(request.headers)
        return httpx.Response(200, json={"success": True, "data": [], "error": None})

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    redis_mgr = MagicMock()
    redis_mgr.enabled = True
    redis_mgr.connect = AsyncMock()
    redis_mgr.close = AsyncMock()
    redis_mgr.dispose = AsyncMock()
    redis_mgr.client = MagicMock()
    redis_mgr.get_client = MagicMock(return_value=redis_mgr.client)
    redis_mgr.client.eval = AsyncMock(return_value=1)
    redis_mgr.client.get = AsyncMock(return_value=None)
    redis_mgr.client.exists = AsyncMock(return_value=0)
    redis_mgr.client.setex = AsyncMock()
    redis_mgr.client.mget = AsyncMock(return_value=["active", "active", "active"])

    gw_settings = GatewaySettings(
        _env_file=None,
        APP_ENV="testing",
        REDIS_ENABLED=True,
        RABBITMQ_ENABLED=False,
        GATEWAY_SERVICE_PRIVATE_KEY_PEM=gw_priv_pem,
        GATEWAY_ENFORCE_EDGE_AUTH=True,
        PLATFORM_SERVICE_URL="http://platform-service:8000",
    )
    app = create_gateway_app(
        gw_settings,
        http_client=mock_http,
        jwks_store=JWKSKeyStore(static_keys={"auth-v1": load_ed25519_public_key(auth_pub_pem)}),
        tenant_jwks_store=JWKSKeyStore(static_keys={"ten-v1": load_ed25519_public_key(ten_pub_pem)}),
        redis_manager=redis_mgr,
    )

    now_ts = int(datetime.now(UTC).timestamp())
    uid = uuid4()
    sid = uuid4()
    pwd_only_jwt = encode_eddsa_jwt(
        {
            "iss": "uhms-auth",
            "aud": "uhms-api",
            "sub": str(uid),
            "sid": str(sid),
            "jti": str(uuid4()),
            "iat": now_ts,
            "exp": now_ts + 300,
            "token_type": "access",
            "amr": ["pwd"],
            "ver": 1,
        },
        private_key=auth_priv,
        kid="auth-v1",
    )
    mfa_jwt = encode_eddsa_jwt(
        {
            "iss": "uhms-auth",
            "aud": "uhms-api",
            "sub": str(uid),
            "sid": str(sid),
            "jti": str(uuid4()),
            "iat": now_ts,
            "exp": now_ts + 300,
            "token_type": "access",
            "amr": ["pwd", "mfa"],
            "mfa_verified_at": now_ts - 5,
            "ver": 1,
        },
        private_key=auth_priv,
        kid="auth-v1",
    )
    tctx, _ = mint_tenant_context_token(
        user_id=uid,
        session_id=sid,
        tenant_id=uuid4(),
        branch_id=None,
        membership_version=1,
        hospital_version=1,
        branch_version=0,
        private_key=ten_priv,
        kid="ten-v1",
    )

    with TestClient(app) as client:
        # 1. pwd-only rejected even with spoofed X-AMR / X-MFA-Verified-At
        r1 = client.get(
            "/api/v1/platform/hospitals",
            headers={"Authorization": f"Bearer {pwd_only_jwt}", "X-AMR": "mfa", "X-MFA-Verified-At": str(now_ts)},
        )
        assert r1.status_code == 403
        assert r1.json()["error"]["code"] == "MFA_REQUIRED"

        # 1b. pwd-only also rejected at Gateway for authorization/platform/* routes
        r1b = client.get(
            "/api/v1/authorization/platform/assignments",
            headers={"Authorization": f"Bearer {pwd_only_jwt}", "X-AMR": "mfa"},
        )
        assert r1b.status_code == 403
        assert r1b.json()["error"]["code"] == "MFA_REQUIRED"

        # 2. X-Tenant-Context prohibited on platform routes
        r2 = client.get(
            "/api/v1/platform/hospitals",
            headers={"Authorization": f"Bearer {mfa_jwt}", TENANT_CONTEXT_HEADER: tctx},
        )
        assert r2.status_code == 403
        assert r2.json()["error"]["code"] == "TENANT_CONTEXT_NOT_ALLOWED"

        # 3. Internal platform route unconditionally blocked
        r3 = client.get("/api/v1/internal/v1/platform/tenants/123/entitlements")
        assert r3.status_code == 404

        # 4. Valid MFA request forwards with signed service & actor assertions and strips spoof headers
        r4 = client.get(
            "/api/v1/platform/hospitals",
            headers={"Authorization": f"Bearer {mfa_jwt}", "X-User-ID": "spoof", "X-MFA-Verified-At": "999"},
        )
        assert r4.status_code == 200
        assert SERVICE_TOKEN_HEADER.lower() in captured_headers
        assert ACTOR_ASSERTION_HEADER.lower() in captured_headers
        assert "x-user-id" not in captured_headers
        assert "x-mfa-verified-at" not in captured_headers


@pytest.mark.asyncio
async def test_entitlement_client_version_fencing_killswitch_and_fail_closed() -> None:
    svc_priv_pem, _ = generate_ed25519_keypair()
    svc_priv = load_ed25519_private_key(svc_priv_pem)
    tid = uuid4()

    # 1. Fail closed if Redis is disabled
    ec_no_redis = EntitlementClient(
        platform_service_url="http://platform-service:8000",
        caller_service="pharmacy",
        service_private_key=svc_priv,
        service_key_id="svc-pharmacy-v1",
        redis_manager=None,
    )
    with pytest.raises(ServiceUnavailableException) as exc:
        await ec_no_redis.check_feature(tenant_id=tid, feature_key="module.pharmacy.enabled")
    assert exc.value.error_code == "ENTITLEMENT_DEPENDENCY_UNAVAILABLE"

    # 2. Kill switch overrides even cached ALLOW
    redis_mgr = MagicMock()
    redis_mgr.enabled = True
    redis_mgr.client = MagicMock()
    redis_mgr.get_client = MagicMock(return_value=redis_mgr.client)
    redis_mgr.client.mget = AsyncMock(return_value=["1", "v:2"])
    ec = EntitlementClient(
        platform_service_url="http://platform-service:8000",
        caller_service="pharmacy",
        service_private_key=svc_priv,
        service_key_id="svc-pharmacy-v1",
        redis_manager=redis_mgr,
    )
    with pytest.raises(ForbiddenException) as exc_ks:
        await ec.check_feature(tenant_id=tid, feature_key="module.pharmacy.enabled")
    assert exc_ks.value.error_code == "FEATURE_KILL_SWITCH_ACTIVE"

    # 3. Stale bundle mismatch forces authoritative HTTP refresh and denies disabled feature
    redis_mgr.client.mget = AsyncMock(return_value=["0", "v:5"])
    redis_mgr.client.get = AsyncMock(return_value=None)

    async def _plat_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "success": True,
                "data": {
                    "tenant_id": str(tid),
                    "entitlement_version": 5,
                    "entitlements": {
                        "module.pharmacy.enabled": {
                            "feature_key": "module.pharmacy.enabled",
                            "enabled": False,
                            "reason": "PLAN_ENTITLEMENT",
                        }
                    },
                },
            },
        )

    ec_http = EntitlementClient(
        platform_service_url="http://platform-service:8000",
        caller_service="pharmacy",
        service_private_key=svc_priv,
        service_key_id="svc-pharmacy-v1",
        redis_manager=redis_mgr,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_plat_handler)),
    )
    with pytest.raises(ForbiddenException) as exc_plan:
        await ec_http.check_feature(tenant_id=tid, feature_key="module.pharmacy.enabled")
    assert exc_plan.value.error_code == "FEATURE_NOT_ENTITLED"


def test_financial_proration_and_secret_pattern_helpers() -> None:
    assert _round_minor_proration(10000, 15, 30) == 5000
    assert _round_minor_proration(1000, 1, 3) == 333
    assert _round_minor_proration(-500, 10, 30) == 0
    assert _contains_secret_pattern("auth.jwt_private_key", "abc") is True
    assert _contains_secret_pattern("app.cert", "-----BEGIN RSA PRIVATE KEY-----") is True
    assert _contains_secret_pattern("onboarding.default_trial_days", 14) is False
