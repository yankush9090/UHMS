"""Unit tests for Phase 0 security primitives, outbox, DLQ consumer, and fail-closed Redis."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import jwt
import pytest
from pydantic import ValidationError

from common.exceptions import RateLimitedException, ServiceUnavailableException, UnauthenticatedException
from common.outbox import OutboxStatus, build_outbox_record, relay_outbox_batch
from common.rabbitmq import RabbitMQManager
from common.security import (
    JWKSKeyStore,
    decode_eddsa_jwt,
    decrypt_outbox_payload,
    ed25519_public_key_to_jwk,
    encode_eddsa_jwt,
    encrypt_outbox_payload,
    enforce_rate_limit,
    generate_aes256_key_b64,
    generate_ed25519_keypair,
    is_session_revoked,
    jwk_to_ed25519_public_key,
    load_ed25519_private_key,
    mint_actor_assertion,
    mint_service_token,
    verify_actor_assertion,
    verify_service_token,
)
from config.config import TestingSettings
from services.auth.models import AuthOutboxEvent
from shared.context import ActorContext
from shared.events import EventEnvelope

pytestmark = pytest.mark.unit


def test_actor_context_is_immutable() -> None:
    actor = ActorContext(actor_type="user", user_id=uuid4(), session_id=uuid4())
    with pytest.raises(ValidationError):
        actor.actor_type = "service"  # type: ignore[misc]


def test_eddsa_jwt_jwks_and_algorithm_rejection() -> None:
    priv_pem, _ = generate_ed25519_keypair()
    priv = load_ed25519_private_key(priv_pem)
    jwk = ed25519_public_key_to_jwk(priv.public_key(), kid="k1")
    pub = jwk_to_ed25519_public_key(jwk)

    now = datetime.now(UTC)
    token = encode_eddsa_jwt(
        {
            "iss": "uhms-auth",
            "aud": "uhms-api",
            "sub": str(uuid4()),
            "sid": str(uuid4()),
            "jti": str(uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
            "token_type": "access",
            "ver": 1,
        },
        private_key=priv,
        kid="k1",
    )
    decoded = decode_eddsa_jwt(
        token,
        public_key=pub,
        issuer="uhms-auth",
        audience="uhms-api",
        expected_token_type="access",
    )
    assert decoded["token_type"] == "access"

    # Reject HS256 or wrong token type
    hs_token = jwt.encode(
        {
            "iss": "uhms-auth",
            "aud": "uhms-api",
            "sub": "u",
            "jti": "j",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
            "token_type": "access",
        },
        "secret",
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    with pytest.raises(UnauthenticatedException):
        decode_eddsa_jwt(
            hs_token,
            public_key=pub,
            issuer="uhms-auth",
            audience="uhms-api",
            expected_token_type="access",
        )


async def test_jwks_key_store_supports_rotation_by_kid() -> None:
    priv1_pem, _ = generate_ed25519_keypair()
    priv2_pem, _ = generate_ed25519_keypair()
    pub1 = load_ed25519_private_key(priv1_pem).public_key()
    pub2 = load_ed25519_private_key(priv2_pem).public_key()

    store = JWKSKeyStore(
        static_keys={
            "kid-old": pub1,
            "kid-new": pub2,
        }
    )
    assert await store.get_key("kid-old") is pub1
    assert await store.get_key("kid-new") is pub2
    with pytest.raises(UnauthenticatedException):
        await store.get_key("kid-unknown")


def test_service_token_and_actor_assertion_verification() -> None:
    priv_pem, _ = generate_ed25519_keypair()
    priv = load_ed25519_private_key(priv_pem)
    pub_keys = {"svc-gateway-v1": priv.public_key()}

    svc_tok = mint_service_token(
        caller_service="gateway",
        target_service="auth",
        private_key=priv,
        kid="svc-gateway-v1",
    )
    assert verify_service_token(svc_tok, target_service="auth", public_keys=pub_keys) == "gateway"
    with pytest.raises(UnauthenticatedException):
        verify_service_token(svc_tok, target_service="billing", public_keys=pub_keys)

    actor = ActorContext(
        actor_type="user",
        user_id=uuid4(),
        session_id=uuid4(),
        tenant_id=uuid4(),
        correlation_id="corr-1",
    )
    assertion = mint_actor_assertion(
        actor,
        target_service="auth",
        private_key=priv,
        kid="svc-gateway-v1",
    )
    verified = verify_actor_assertion(assertion, target_service="auth", public_keys=pub_keys)
    assert verified.user_id == actor.user_id
    assert verified.tenant_id == actor.tenant_id


def test_outbox_aead_encryption_roundtrip_and_tamper_rejection() -> None:
    key = generate_aes256_key_b64()
    encrypted = encrypt_outbox_payload(
        {"destination_email": "user@example.com", "reset_url": "https://app/reset?token=raw"},
        key_b64=key,
    )
    assert "raw" not in json.dumps(encrypted)
    decrypted = decrypt_outbox_payload(encrypted, key_b64=key)
    assert decrypted["destination_email"] == "user@example.com"
    assert decrypted["reset_url"].endswith("token=raw")

    with pytest.raises(Exception):
        decrypt_outbox_payload({**encrypted, "enc_kid": "tampered"}, key_b64=key)


async def test_fail_closed_redis_revocation_and_rate_limit() -> None:
    with pytest.raises(ServiceUnavailableException):
        await is_session_revoked(None, session_id=uuid4())

    with pytest.raises(ServiceUnavailableException):
        await enforce_rate_limit(None, bucket_key="rl:test", max_attempts=5, window_seconds=60)

    mock_client = MagicMock()
    mock_client.eval = AsyncMock(side_effect=[1, 2, 3])
    mock_rm = MagicMock()
    mock_rm.enabled = True
    mock_rm.get_client.return_value = mock_client

    await enforce_rate_limit(mock_rm, bucket_key="rl:test", max_attempts=2, window_seconds=60)
    await enforce_rate_limit(mock_rm, bucket_key="rl:test", max_attempts=2, window_seconds=60)
    with pytest.raises(RateLimitedException):
        await enforce_rate_limit(mock_rm, bucket_key="rl:test", max_attempts=2, window_seconds=60)


async def test_outbox_relay_retries_and_dlq_consumer_handling() -> None:
    row = build_outbox_record(
        AuthOutboxEvent,
        event_name="auth.user.registered.v1",
        correlation_id="corr-out-1",
        causation_id=uuid4(),
        payload={"user_id": str(uuid4())},
    )
    assert row.status == OutboxStatus.PENDING.value

    class _FakeScalars:
        def all(self) -> list[AuthOutboxEvent]:
            return [row]

    fake_session = MagicMock()
    fake_session.scalars = AsyncMock(return_value=_FakeScalars())
    fake_session.flush = AsyncMock()

    failing_mq = MagicMock()
    failing_mq.publish_event = AsyncMock(side_effect=ConnectionError("broker down"))
    res = await relay_outbox_batch(
        fake_session,
        AuthOutboxEvent,
        failing_mq,
        source_service="auth",
        max_attempts=2,
    )
    assert res == {"published": 0, "retried": 1, "failed": 0}
    assert row.attempts == 1
    assert row.status == OutboxStatus.PENDING.value

    # Force next_attempt_at due and exhaust max_attempts -> FAILED
    row.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
    res2 = await relay_outbox_batch(
        fake_session,
        AuthOutboxEvent,
        failing_mq,
        source_service="auth",
        max_attempts=2,
    )
    assert res2 == {"published": 0, "retried": 0, "failed": 1}
    assert row.status == OutboxStatus.FAILED.value

    # Consumer malformed payload -> nack(requeue=False)
    settings = TestingSettings(
        _env_file=None,
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        RABBITMQ_ENABLED=False,
    )
    mq = RabbitMQManager(settings)
    bad_msg = MagicMock()
    bad_msg.body = b"{invalid-json"
    bad_msg.nack = AsyncMock()
    await mq.handle_incoming_message(bad_msg, AsyncMock())
    bad_msg.nack.assert_awaited_once_with(requeue=False)

    valid_env = EventEnvelope(
        event_name="auth.login.succeeded.v1",
        source_service="auth",
        payload={"user_id": str(uuid4())},
    )
    good_msg = MagicMock()
    good_msg.body = valid_env.model_dump_json().encode("utf-8")
    good_msg.headers = {}
    good_msg.ack = AsyncMock()
    await mq.handle_incoming_message(good_msg, AsyncMock())
    good_msg.ack.assert_awaited_once()
