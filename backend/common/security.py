"""Phase 0 shared security contracts: EdDSA/Ed25519 JWT, JWKS, service identity, fail-closed Redis, and AEAD."""

from __future__ import annotations

import base64
import hmac
import json
import os
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
from cryptography.hazmat.primitives import hmac as crypto_hmac, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA1, SHA256
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from fastapi import Request
from jwt.exceptions import InvalidTokenError
from redis.exceptions import RedisError

from common.exceptions import (
    ForbiddenException,
    RateLimitedException,
    ServiceUnavailableException,
    UnauthenticatedException,
)
from common.logging import CORRELATION_ID_HEADER, get_correlation_id, get_logger
from common.redis import RedisManager
from shared.context import ActorContext, get_actor_context

logger = get_logger("uhms.security")

ALLOWED_JWT_ALGORITHMS = ["EdDSA"]
SERVICE_TOKEN_HEADER = "X-Service-Authorization"
ACTOR_ASSERTION_HEADER = "X-Actor-Assertion"
RESOURCE_ASSERTION_HEADER = "X-Resource-Assertion"
TENANT_CONTEXT_HEADER = "X-Tenant-Context"
RESERVED_INTERNAL_HEADERS = frozenset(
    {
        "x-user-id",
        "x-session-id",
        "x-tenant-id",
        "x-branch-id",
        "x-actor-type",
        "x-service-authorization",
        "x-actor-assertion",
        "x-resource-assertion",
        "x-internal-actor",
        "x-tenant-context",
        "x-amr",
        "x-mfa-verified-at",
        "x-auth-time",
        "x-roles",
        "x-permissions",
        "x-break-glass",
        "x-authz-scope",
    }
)

_RATE_LIMIT_LUA = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return current
"""

_SVC_KID_RE = re.compile(r"^svc-([a-z][a-z0-9_]*?)(?:-v[0-9]+)?$")
_ALL_KEY_PURPOSES = frozenset({"service", "actor_assertion", "resource_assertion"})
_GATEWAY_KEY_PURPOSES = frozenset({"service", "actor_assertion"})


@dataclass(frozen=True)
class ServiceKeyBinding:
    """Cryptographic key-ID binding restricting signing key to one service & key purposes."""

    service_name: str
    purposes: frozenset[str] = _ALL_KEY_PURPOSES


def resolve_service_key_binding(
    kid: str,
    key_bindings: dict[str, ServiceKeyBinding] | None = None,
) -> ServiceKeyBinding:
    """Resolve an authorized signing key's bound service identity or fail closed."""
    if key_bindings is not None:
        binding = key_bindings.get(kid)
        if binding is None:
            raise UnauthenticatedException("Signing key ID is not bound to an authorized service.")
        return binding
    if kid.startswith("gw-"):
        return ServiceKeyBinding(service_name="gateway", purposes=_GATEWAY_KEY_PURPOSES)
    match = _SVC_KID_RE.match(kid)
    if match:
        svc = match.group(1)
        purposes = _GATEWAY_KEY_PURPOSES if svc == "gateway" else _ALL_KEY_PURPOSES
        return ServiceKeyBinding(service_name=svc, purposes=purposes)
    raise UnauthenticatedException("Unbound or unauthorized signing key identifier.")


def parse_service_key_registry(
    raw_json: str | None,
) -> tuple[dict[str, Ed25519PublicKey], dict[str, ServiceKeyBinding]]:
    """Parse SERVICE_PUBLIC_KEYS_JSON supporting string PEM or explicit {public_key, service, purposes}."""
    if not raw_json:
        return {}, {}
    loaded = json.loads(raw_json)
    pub_keys: dict[str, Ed25519PublicKey] = {}
    bindings: dict[str, ServiceKeyBinding] = {}
    for raw_kid, entry in loaded.items():
        kid = str(raw_kid)
        if isinstance(entry, str):
            pub_keys[kid] = load_ed25519_public_key(entry.replace("\\n", "\n"))
            bindings[kid] = resolve_service_key_binding(kid, None)
        elif isinstance(entry, dict):
            pem = str(entry["public_key"]).replace("\\n", "\n")
            svc = str(entry["service"]).strip().lower()
            raw_purp = entry.get("purposes")
            purposes = frozenset(str(p) for p in raw_purp) if raw_purp else (
                _GATEWAY_KEY_PURPOSES if svc == "gateway" else _ALL_KEY_PURPOSES
            )
            pub_keys[kid] = load_ed25519_public_key(pem)
            bindings[kid] = ServiceKeyBinding(service_name=svc, purposes=purposes)
    return pub_keys, bindings


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    padding = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + padding)


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate a new Ed25519 keypair encoded as PEM strings (private, public)."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return private_pem, public_pem


def load_ed25519_private_key(pem: str) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM text."""
    loaded = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key.")
    return loaded


def load_ed25519_public_key(pem: str) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM text."""
    loaded = serialization.load_pem_public_key(pem.encode("utf-8"))
    if not isinstance(loaded, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 public key.")
    return loaded


def ed25519_public_key_to_jwk(public_key: Ed25519PublicKey, *, kid: str) -> dict[str, Any]:
    """Serialize an Ed25519 public key into a standard OKP JWK entry."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": kid,
        "x": _b64url_encode(raw),
    }


def jwk_to_ed25519_public_key(jwk_dict: dict[str, Any]) -> Ed25519PublicKey:
    """Parse and strictly validate an Ed25519 JWK object."""
    if jwk_dict.get("kty") != "OKP" or jwk_dict.get("crv") != "Ed25519":
        raise UnauthenticatedException("Unsupported JWK key type or curve.")
    alg = jwk_dict.get("alg")
    if alg is not None and alg != "EdDSA":
        raise UnauthenticatedException("Unsupported JWK algorithm.")
    raw_x = jwk_dict.get("x")
    if not isinstance(raw_x, str) or not raw_x:
        raise UnauthenticatedException("Malformed JWK public key.")
    try:
        return Ed25519PublicKey.from_public_bytes(_b64url_decode(raw_x))
    except Exception as exc:
        raise UnauthenticatedException("Invalid Ed25519 public key.") from exc


def encode_eddsa_jwt(
    claims: dict[str, Any],
    *,
    private_key: Ed25519PrivateKey,
    kid: str,
) -> str:
    """Sign a JWT strictly using EdDSA (Ed25519) with a key ID header."""
    return jwt.encode(
        claims,
        private_key,
        algorithm="EdDSA",
        headers={"kid": kid, "typ": "JWT"},
    )


def decode_eddsa_jwt(
    token: str,
    *,
    public_key: Ed25519PublicKey,
    issuer: str,
    audience: str,
    expected_token_type: str,
    required_claims: tuple[str, ...] = ("exp", "iat", "sub", "iss", "aud", "jti", "token_type"),
) -> dict[str, Any]:
    """Verify an EdDSA JWT enforcing strict algorithm, kid, issuer, audience, and token_type."""
    try:
        header = jwt.get_unverified_header(token)
    except InvalidTokenError as exc:
        raise UnauthenticatedException("Invalid authentication token.") from exc

    if header.get("alg") != "EdDSA" or not header.get("kid"):
        raise UnauthenticatedException("Unsupported or missing token signature metadata.")

    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            key=public_key,
            algorithms=ALLOWED_JWT_ALGORITHMS,
            issuer=issuer,
            audience=audience,
            options={"require": list(required_claims)},
        )
    except InvalidTokenError as exc:
        raise UnauthenticatedException("Invalid or expired token.") from exc

    if payload.get("token_type") != expected_token_type:
        raise UnauthenticatedException("Invalid token type.")
    iat_raw = payload.get("iat")
    if iat_raw is not None and int(iat_raw) > int(datetime.now(UTC).timestamp()) + 30:
        raise UnauthenticatedException("Token issued-at timestamp is invalid.")
    return payload


class JWKSKeyStore:
    """Caches public Ed25519 verification keys by kid from local keys or remote JWKS."""

    def __init__(
        self,
        *,
        jwks_url: str | None = None,
        static_keys: dict[str, Ed25519PublicKey] | None = None,
        cache_ttl_seconds: int = 300,
    ) -> None:
        self._jwks_url = jwks_url
        self._keys: dict[str, Ed25519PublicKey] = dict(static_keys or {})
        self._cache_ttl = cache_ttl_seconds
        self._last_fetched_at = 0.0

    def register_key(self, kid: str, public_key: Ed25519PublicKey) -> None:
        self._keys[kid] = public_key

    async def refresh(self, client: httpx.AsyncClient | None = None) -> None:
        """Fetch public keys from the configured JWKS endpoint."""
        if not self._jwks_url:
            return
        owns_client = client is None
        http_client = client or httpx.AsyncClient(timeout=3.0)
        try:
            resp = await http_client.get(self._jwks_url)
            resp.raise_for_status()
            body = resp.json()
            keys = body.get("keys", [])
            loaded: dict[str, Ed25519PublicKey] = {}
            for item in keys:
                kid = item.get("kid")
                if isinstance(kid, str) and kid:
                    loaded[kid] = jwk_to_ed25519_public_key(item)
            self._keys.update(loaded)
            self._last_fetched_at = time.monotonic()
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            logger.warning("Failed to refresh JWKS keys", extra={"error_type": type(exc).__name__})
            raise ServiceUnavailableException("Authentication key service unavailable.") from exc
        finally:
            if owns_client:
                await http_client.aclose()

    async def get_key(self, kid: str, *, client: httpx.AsyncClient | None = None) -> Ed25519PublicKey:
        """Resolve a verification key by kid, refreshing JWKS once on cache miss/expiry."""
        expired = self._jwks_url and (time.monotonic() - self._last_fetched_at > self._cache_ttl)
        if kid not in self._keys:
            await self.refresh(client=client)
        elif expired:
            try:
                await self.refresh(client=client)
            except ServiceUnavailableException:
                logger.warning("JWKS background refresh failed; using cached key", extra={"kid": kid})
        key = self._keys.get(kid)
        if key is None:
            raise UnauthenticatedException("Unknown token signing key.")
        return key


async def validate_user_access_token(
    token: str,
    *,
    key_store: JWKSKeyStore,
    redis_manager: RedisManager | None,
    issuer: str,
    audience: str,
    http_client: httpx.AsyncClient | None = None,
) -> ActorContext:
    """Validate EdDSA access JWT and fail-closed Redis session revocation."""
    try:
        header = jwt.get_unverified_header(token)
    except InvalidTokenError as exc:
        raise UnauthenticatedException("Invalid authentication token.") from exc

    kid = header.get("kid")
    if header.get("alg") != "EdDSA" or not isinstance(kid, str) or not kid:
        raise UnauthenticatedException("Unsupported or missing token signature metadata.")

    public_key = await key_store.get_key(kid, client=http_client)
    payload = decode_eddsa_jwt(
        token,
        public_key=public_key,
        issuer=issuer,
        audience=audience,
        expected_token_type="access",
        required_claims=("exp", "iat", "sub", "sid", "iss", "aud", "jti", "token_type", "ver"),
    )

    try:
        user_id = UUID(str(payload["sub"]))
        session_id = UUID(str(payload["sid"]))
    except (ValueError, TypeError) as exc:
        raise UnauthenticatedException("Malformed token identity claims.") from exc

    if await is_session_revoked(redis_manager, session_id=session_id):
        raise UnauthenticatedException("Session has been revoked.")

    raw_amr = payload.get("amr")
    amr_tuple: tuple[str, ...] = ()
    if isinstance(raw_amr, list | tuple):
        amr_tuple = tuple(str(item).strip() for item in raw_amr if isinstance(item, str) and item.strip())

    mfa_verified_at = _parse_optional_utc_timestamp(payload.get("mfa_verified_at"))

    return ActorContext(
        user_id=user_id,
        session_id=session_id,
        actor_type="user",
        tenant_id=UUID(str(payload["tenant_id"])) if payload.get("tenant_id") else None,
        branch_id=UUID(str(payload["branch_id"])) if payload.get("branch_id") else None,
        amr=amr_tuple,
        mfa_verified_at=mfa_verified_at,
        correlation_id=get_correlation_id(),
    )


def mint_service_token(
    *,
    caller_service: str,
    target_service: str,
    private_key: Ed25519PrivateKey,
    kid: str,
    issuer: str = "uhms-service",
    ttl_seconds: int = 120,
) -> str:
    """Mint a short-lived audience-restricted service identity token."""
    now = datetime.now(UTC)
    claims = {
        "iss": issuer,
        "sub": f"svc:{caller_service}",
        "aud": target_service,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "jti": str(uuid4()),
        "token_type": "service",
    }
    return encode_eddsa_jwt(claims, private_key=private_key, kid=kid)


def verify_service_token(
    token: str,
    *,
    target_service: str,
    public_keys: dict[str, Ed25519PublicKey],
    issuer: str = "uhms-service",
    key_bindings: dict[str, ServiceKeyBinding] | None = None,
    expected_caller_service: str | None = None,
) -> str:
    """Verify an incoming service token with strict cryptographic `kid`-to-service binding."""
    try:
        header = jwt.get_unverified_header(token)
    except InvalidTokenError as exc:
        raise UnauthenticatedException("Invalid service token.") from exc

    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in public_keys:
        raise UnauthenticatedException("Unrecognized service signing key.")

    binding = resolve_service_key_binding(kid, key_bindings)
    if "service" not in binding.purposes:
        raise UnauthenticatedException("Signing key is not authorized for service identity tokens.")

    payload = decode_eddsa_jwt(
        token,
        public_key=public_keys[kid],
        issuer=issuer,
        audience=target_service,
        expected_token_type="service",
    )
    sub = str(payload.get("sub", ""))
    if not sub.startswith("svc:") or len(sub) <= 4:
        raise UnauthenticatedException("Invalid service token subject.")
    caller = sub[4:]
    if caller != binding.service_name:
        raise UnauthenticatedException("Service signing key does not match claimed service identity.")
    if expected_caller_service is not None and caller != expected_caller_service:
        raise ForbiddenException(
            f"Endpoint requires caller service '{expected_caller_service}'.",
            error_code="CALLER_SERVICE_UNTRUSTED",
        )
    return caller


def mint_actor_assertion(
    actor: ActorContext,
    *,
    target_service: str,
    private_key: Ed25519PrivateKey,
    kid: str,
    issuer: str = "uhms-gateway",
    ttl_seconds: int = 60,
    signer_service: str | None = None,
) -> str:
    """Mint a signed internal actor-context assertion with restricted audience."""
    now = datetime.now(UTC)
    sub = str(actor.user_id) if actor.user_id else f"svc:{actor.service_name or 'anonymous'}"
    claims: dict[str, Any] = {
        "iss": issuer,
        "sub": sub,
        "aud": target_service,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "jti": str(uuid4()),
        "token_type": "actor_assertion",
        "actor_type": actor.actor_type,
        "user_id": str(actor.user_id) if actor.user_id else None,
        "session_id": str(actor.session_id) if actor.session_id else None,
        "service_name": signer_service or actor.service_name,
        "tenant_id": str(actor.tenant_id) if actor.tenant_id else None,
        "branch_id": str(actor.branch_id) if actor.branch_id else None,
        "amr": list(actor.amr),
        "mfa_verified_at": actor.mfa_verified_at,
        "correlation_id": actor.correlation_id,
    }
    return encode_eddsa_jwt(claims, private_key=private_key, kid=kid)


def verify_actor_assertion(
    token: str,
    *,
    target_service: str,
    public_keys: dict[str, Ed25519PublicKey],
    issuer: str = "uhms-gateway",
    key_bindings: dict[str, ServiceKeyBinding] | None = None,
    expected_signer_service: str | None = None,
) -> ActorContext:
    """Verify an internal actor-context assertion and enforce `kid`-to-service binding."""
    try:
        header = jwt.get_unverified_header(token)
    except InvalidTokenError as exc:
        raise UnauthenticatedException("Invalid actor assertion.") from exc

    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in public_keys:
        raise UnauthenticatedException("Unrecognized actor assertion signing key.")

    binding = resolve_service_key_binding(kid, key_bindings)
    if "actor_assertion" not in binding.purposes:
        raise UnauthenticatedException("Signing key is not authorized for actor assertions.")
    if expected_signer_service is not None and binding.service_name != expected_signer_service:
        raise UnauthenticatedException("Actor assertion signing key does not match calling service.")

    payload = decode_eddsa_jwt(
        token,
        public_key=public_keys[kid],
        issuer=issuer,
        audience=target_service,
        expected_token_type="actor_assertion",
    )
    claimed_service = payload.get("service_name")
    if claimed_service is not None and claimed_service != binding.service_name:
        raise UnauthenticatedException("Actor assertion service_name claim mismatches signing key identity.")

    raw_amr = payload.get("amr")
    amr_tuple: tuple[str, ...] = ()
    if isinstance(raw_amr, list | tuple):
        amr_tuple = tuple(str(item).strip() for item in raw_amr if isinstance(item, str) and item.strip())

    mfa_verified_at = _parse_optional_utc_timestamp(payload.get("mfa_verified_at"))

    return ActorContext(
        user_id=UUID(payload["user_id"]) if payload.get("user_id") else None,
        session_id=UUID(payload["session_id"]) if payload.get("session_id") else None,
        actor_type=payload.get("actor_type", "anonymous"),
        service_name=binding.service_name,
        tenant_id=UUID(payload["tenant_id"]) if payload.get("tenant_id") else None,
        branch_id=UUID(payload["branch_id"]) if payload.get("branch_id") else None,
        amr=amr_tuple,
        mfa_verified_at=mfa_verified_at,
        correlation_id=payload.get("correlation_id"),
    )


def mint_resource_assertion(
    *,
    owner_service: str,
    resource_type: str,
    tenant_id: UUID | str | None,
    private_key: Ed25519PrivateKey,
    kid: str,
    resource_id: UUID | str | None = None,
    branch_id: UUID | str | None = None,
    department_id: UUID | str | None = None,
    owner_user_id: UUID | str | None = None,
    assigned_user_ids: tuple[str, ...] | list[str] = (),
    created_by: UUID | str | None = None,
    classification: str | None = None,
    status: str | None = None,
    caller_service: str | None = None,
    permission: str | None = None,
    target_service: str = "authorization",
    issuer: str = "uhms-service",
    ttl_seconds: int = 60,
) -> str:
    """Mint a short-lived EdDSA assertion attesting resource ownership, caller, action, and sensitivity."""
    now = datetime.now(UTC)
    claims: dict[str, Any] = {
        "iss": issuer,
        "sub": f"svc:{owner_service}",
        "aud": target_service,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "jti": str(uuid4()),
        "token_type": "resource_assertion",
        "resource_type": resource_type,
        "resource_id": str(resource_id) if resource_id is not None else None,
        "tenant_id": str(tenant_id) if tenant_id is not None else None,
        "branch_id": str(branch_id) if branch_id is not None else None,
        "department_id": str(department_id) if department_id is not None else None,
        "owner_user_id": str(owner_user_id) if owner_user_id is not None else None,
        "assigned_user_ids": [str(u) for u in assigned_user_ids],
        "created_by": str(created_by) if created_by is not None else None,
        "classification": classification,
        "status": status,
        "caller_service": caller_service,
        "permission": permission,
    }
    return encode_eddsa_jwt(claims, private_key=private_key, kid=kid)


def verify_resource_assertion(
    token: str,
    *,
    expected_owner_service: str | None = None,
    expected_caller_service: str | None = None,
    target_service: str = "authorization",
    public_keys: dict[str, Ed25519PublicKey],
    issuer: str = "uhms-service",
    key_bindings: dict[str, ServiceKeyBinding] | None = None,
) -> dict[str, Any]:
    """Verify signed X-Resource-Assertion enforcing `kid`-to-owner cryptographic binding & claim integrity."""
    try:
        header = jwt.get_unverified_header(token)
    except InvalidTokenError as exc:
        raise ForbiddenException("Invalid resource assertion.", error_code="ATTRIBUTE_AUTHORITY_DENIED") from exc

    kid = header.get("kid")
    if header.get("alg") != "EdDSA" or not isinstance(kid, str) or kid not in public_keys:
        raise ForbiddenException(
            "Unrecognized resource assertion signing key.",
            error_code="ATTRIBUTE_AUTHORITY_DENIED",
        )

    try:
        binding = resolve_service_key_binding(kid, key_bindings)
    except UnauthenticatedException as exc:
        raise ForbiddenException(exc.message, error_code="ATTRIBUTE_AUTHORITY_DENIED") from exc

    if "resource_assertion" not in binding.purposes:
        raise ForbiddenException(
            "Signing key is not authorized for resource assertions.",
            error_code="ATTRIBUTE_AUTHORITY_DENIED",
        )

    try:
        payload = decode_eddsa_jwt(
            token,
            public_key=public_keys[kid],
            issuer=issuer,
            audience=target_service,
            expected_token_type="resource_assertion",
            required_claims=(
                "exp",
                "iat",
                "sub",
                "iss",
                "aud",
                "jti",
                "token_type",
                "resource_type",
                "resource_id",
                "tenant_id",
                "caller_service",
                "permission",
            ),
        )
    except UnauthenticatedException as exc:
        raise ForbiddenException(exc.message, error_code="ATTRIBUTE_AUTHORITY_DENIED") from exc

    sub = str(payload.get("sub", ""))
    if not sub.startswith("svc:") or len(sub) <= 4:
        raise ForbiddenException("Invalid resource assertion subject.", error_code="ATTRIBUTE_AUTHORITY_DENIED")
    owner_service = sub[4:]
    if owner_service != binding.service_name:
        raise ForbiddenException(
            "Resource assertion signing key cannot claim another owning service.",
            error_code="ATTRIBUTE_AUTHORITY_DENIED",
        )
    if expected_owner_service is not None and owner_service != expected_owner_service:
        raise ForbiddenException(
            "Resource assertion issuer does not own target resource type.",
            error_code="ATTRIBUTE_AUTHORITY_DENIED",
        )
    for req_field in ("resource_type", "resource_id", "tenant_id", "caller_service", "permission"):
        val = payload.get(req_field)
        if not isinstance(val, str) or not val.strip():
            raise ForbiddenException(
                f"Resource assertion missing required claim '{req_field}'.",
                error_code="ATTRIBUTE_AUTHORITY_DENIED",
            )
    try:
        UUID(str(payload["tenant_id"]))
    except (ValueError, TypeError) as exc:
        raise ForbiddenException("Malformed resource assertion tenant_id.", error_code="ATTRIBUTE_AUTHORITY_DENIED") from exc
    if expected_caller_service is not None and payload["caller_service"] != expected_caller_service:
        raise ForbiddenException(
            "Resource assertion caller_service mismatch.",
            error_code="ATTRIBUTE_AUTHORITY_DENIED",
        )
    try:
        UUID(str(payload["jti"]))
    except (ValueError, KeyError, TypeError) as exc:
        raise ForbiddenException("Malformed resource assertion jti.", error_code="ATTRIBUTE_AUTHORITY_DENIED") from exc
    payload["owner_service"] = owner_service
    return payload


def generate_aes256_key_b64() -> str:
    """Generate a URL-safe base64-encoded 256-bit AES-GCM key."""
    return _b64url_encode(AESGCM.generate_key(bit_length=256))


def encrypt_outbox_payload(
    data: dict[str, Any],
    *,
    key_b64: str,
    enc_kid: str = "enc-v1",
) -> dict[str, str]:
    """Encrypt a sensitive delivery payload using AES-256-GCM."""
    key_bytes = _b64url_decode(key_b64)
    if len(key_bytes) != 32:
        raise ValueError("AES-256-GCM key must decode to 32 bytes.")
    nonce = os.urandom(12)
    plaintext = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    aad = enc_kid.encode("utf-8")
    ciphertext = AESGCM(key_bytes).encrypt(nonce, plaintext, aad)
    return {
        "enc_alg": "AES-256-GCM",
        "enc_kid": enc_kid,
        "nonce": _b64url_encode(nonce),
        "ciphertext": _b64url_encode(ciphertext),
    }


def _parse_optional_utc_timestamp(raw_val: Any) -> int | None:
    """Strictly parse an optional non-future UTC epoch timestamp."""
    if raw_val is None:
        return None
    if isinstance(raw_val, bool) or not isinstance(raw_val, int):
        raise UnauthenticatedException("Invalid MFA verification timestamp.")
    now_ts = int(datetime.now(UTC).timestamp())
    if raw_val <= 0 or raw_val > now_ts + 30:
        raise UnauthenticatedException("Invalid MFA verification timestamp.")
    return raw_val


def encrypt_aead_secret(
    plaintext: bytes,
    *,
    key_b64: str,
    enc_kid: str = "mfa-enc-v1",
    aad_context: str = "",
) -> dict[str, str]:
    """Encrypt secret bytes using AES-256-GCM bound to explicit context AAD."""
    key_bytes = _b64url_decode(key_b64)
    if len(key_bytes) != 32:
        raise ValueError("AES-256-GCM key must decode to 32 bytes.")
    nonce = os.urandom(12)
    aad = f"{enc_kid}:{aad_context}".encode("utf-8")
    ciphertext = AESGCM(key_bytes).encrypt(nonce, plaintext, aad)
    return {
        "enc_alg": "AES-256-GCM",
        "enc_kid": enc_kid,
        "nonce": _b64url_encode(nonce),
        "ciphertext": _b64url_encode(ciphertext),
    }


def decrypt_aead_secret(
    encrypted: dict[str, Any],
    *,
    key_b64: str,
    aad_context: str = "",
) -> bytes:
    """Decrypt AES-256-GCM secret bytes and verify AAD context binding."""
    if encrypted.get("enc_alg") != "AES-256-GCM":
        raise ValueError("Unsupported encryption algorithm.")
    key_bytes = _b64url_decode(key_b64)
    if len(key_bytes) != 32:
        raise ValueError("AES-256-GCM key must decode to 32 bytes.")
    nonce = _b64url_decode(str(encrypted["nonce"]))
    ciphertext = _b64url_decode(str(encrypted["ciphertext"]))
    aad = f"{encrypted['enc_kid']}:{aad_context}".encode("utf-8")
    return AESGCM(key_bytes).decrypt(nonce, ciphertext, aad)


def generate_totp_secret() -> bytes:
    """Generate a 20-byte cryptographic random TOTP seed (160 bits per RFC 6238)."""
    return os.urandom(20)


def build_totp_provisioning_uri(
    secret_bytes: bytes,
    *,
    account_name: str,
    issuer: str = "UHMS",
) -> str:
    """Build standard Base32 otpauth://totp/ URI without logging raw secret."""
    from urllib.parse import quote

    b32 = base64.b32encode(secret_bytes).decode("ascii").rstrip("=")
    label = quote(f"{issuer}:{account_name}")
    return f"otpauth://totp/{label}?secret={b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def verify_totp_code(
    secret_bytes: bytes,
    code: str,
    *,
    now_ts: int | None = None,
    skew_steps: int = 1,
    period: int = 30,
) -> int | None:
    """Verify 6-digit RFC 6238 TOTP code in constant time, returning matched time_step or None."""
    cleaned = code.strip()
    if len(cleaned) != 6 or not cleaned.isascii() or not cleaned.isdigit():
        return None
    ts = int(time.time()) if now_ts is None else int(now_ts)
    current_step = ts // period
    totp = TOTP(secret_bytes, 6, SHA1(), period)
    matched_step: int | None = None
    code_bytes = cleaned.encode("ascii")
    for offset in range(-skew_steps, skew_steps + 1):
        candidate_step = current_step + offset
        if candidate_step < 0:
            continue
        expected = totp.generate(candidate_step * period)
        if len(expected) == len(code_bytes) and hmac.compare_digest(expected, code_bytes):
            matched_step = candidate_step
    return matched_step


def hash_recovery_code(raw_code: str, *, key_b64: str) -> str:
    """Derive a domain-separated HMAC-SHA256 digest for single-use MFA recovery codes."""
    key_bytes = _b64url_decode(key_b64)
    normalized = raw_code.strip().upper().replace("-", "")
    h = crypto_hmac.HMAC(key_bytes, SHA256())
    h.update(b"uhms-mfa-recovery:" + normalized.encode("utf-8"))
    return h.finalize().hex()


def decrypt_outbox_payload(encrypted: dict[str, str], *, key_b64: str) -> dict[str, Any]:
    """Decrypt an AES-256-GCM encrypted outbox delivery payload."""
    if encrypted.get("enc_alg") != "AES-256-GCM":
        raise ValueError("Unsupported outbox encryption algorithm.")
    key_bytes = _b64url_decode(key_b64)
    nonce = _b64url_decode(encrypted["nonce"])
    ciphertext = _b64url_decode(encrypted["ciphertext"])
    aad = encrypted["enc_kid"].encode("utf-8")
    plaintext = AESGCM(key_bytes).decrypt(nonce, ciphertext, aad)
    result = json.loads(plaintext.decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("Decrypted outbox payload must be a JSON object.")
    return result


def _require_redis_client(redis_manager: RedisManager | None) -> Any:
    """Return an active Redis client or fail closed with 503 AUTH_DEPENDENCY_UNAVAILABLE."""
    if redis_manager is None or not redis_manager.enabled:
        raise ServiceUnavailableException("Required Redis security store is disabled.")
    client = redis_manager.get_client()
    if client is None:
        raise ServiceUnavailableException("Required Redis security store is unavailable.")
    return client


async def _redis_setex(
    redis_manager: RedisManager | None,
    *,
    key: str,
    value: str,
    ttl_seconds: int,
    detail: str = "Security state store unavailable.",
) -> None:
    """Write a security gate/revocation key in Redis; fails closed on Redis error."""
    client = _require_redis_client(redis_manager)
    try:
        await client.setex(key, max(1, ttl_seconds), value)
    except (RedisError, OSError, TimeoutError) as exc:
        logger.error("Failed to write security key to Redis", extra={"error_type": type(exc).__name__})
        raise ServiceUnavailableException(detail) from exc


async def _redis_mget(
    redis_manager: RedisManager | None,
    keys: list[str],
    *,
    detail: str = "Security state store unavailable.",
) -> list[str | None]:
    """Batch-read security gate keys from Redis; fails closed on Redis error."""
    client = _require_redis_client(redis_manager)
    try:
        raw_values = await client.mget(keys)
    except (RedisError, OSError, TimeoutError) as exc:
        logger.error("Failed to read security keys from Redis", extra={"error_type": type(exc).__name__})
        raise ServiceUnavailableException(detail) from exc
    result: list[str | None] = []
    for item in raw_values:
        if item is None:
            result.append(None)
        elif isinstance(item, bytes):
            result.append(item.decode("utf-8"))
        else:
            result.append(str(item))
    return result


def mint_tenant_context_token(
    *,
    user_id: UUID,
    session_id: UUID,
    tenant_id: UUID,
    branch_id: UUID | None,
    membership_version: int,
    hospital_version: int = 1,
    branch_version: int = 0,
    private_key: Ed25519PrivateKey,
    kid: str,
    issuer: str = "uhms-tenant",
    audience: str = "uhms-gateway",
    ttl_seconds: int = 900,
) -> tuple[str, UUID]:
    """Mint a short-lived EdDSA TenantContextToken bound to exact user, session, and versions."""
    now = datetime.now(UTC)
    jti = uuid4()
    claims: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": str(user_id),
        "sid": str(session_id),
        "tenant_id": str(tenant_id),
        "branch_id": str(branch_id) if branch_id is not None else None,
        "ver": int(membership_version),
        "h_ver": int(hospital_version),
        "b_ver": int(branch_version) if branch_id is not None else 0,
        "jti": str(jti),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "token_type": "tenant_context",
    }
    return encode_eddsa_jwt(claims, private_key=private_key, kid=kid), jti


AuthoritativeContextVerifier = Callable[..., Awaitable[None]]


def _parse_min_ver_gate(raw_val: str | None) -> tuple[bool, int | None]:
    """Parse `(is_revoked, min_version)` from a Redis gate value; corrupt formats fail closed."""
    if raw_val is None:
        return False, None
    if raw_val == "revoked":
        return True, None
    if raw_val.startswith("min_ver:"):
        try:
            ver = int(raw_val.split(":", 1)[1])
            return (False, ver) if ver >= 1 else (True, None)
        except ValueError:
            return True, None
    return True, None


def _check_min_ver_gate(
    raw_val: str | None,
    *,
    token_ver: int,
    inactive_code: str,
    inactive_msg: str,
    stale_msg: str,
) -> bool:
    """Validate an individual Redis version gate. Returns True on cache miss (`raw_val is None`)."""
    if raw_val is None:
        return True
    revoked, min_ver = _parse_min_ver_gate(raw_val)
    if revoked or min_ver is None:
        raise ForbiddenException(inactive_msg, error_code=inactive_code)
    if token_ver < min_ver:
        raise ForbiddenException(stale_msg, error_code="TENANT_CONTEXT_STALE")
    return False


async def read_context_gates(
    redis_manager: RedisManager | None,
    *,
    tenant_id: UUID | str,
    user_id: UUID | str,
    branch_id: UUID | str | None = None,
) -> tuple[bool, int | None, bool, bool]:
    """Read membership, tenant, and optional branch Redis gates in one batch; fails closed.

    Returns `(member_revoked, member_min_ver, tenant_revoked, branch_revoked)`.
    """
    keys = [
        f"tctx:gate:{tenant_id}:{user_id}",
        f"tctx:tenant_gate:{tenant_id}",
    ]
    if branch_id is not None:
        keys.append(f"tctx:branch_gate:{branch_id}")

    values = await _redis_mget(
        redis_manager,
        keys,
        detail="Tenant context revocation store unavailable.",
    )
    raw_member, raw_tenant = values[0], values[1]
    raw_branch = values[2] if branch_id is not None else None

    member_revoked, member_min_ver = _parse_min_ver_gate(raw_member)
    tenant_revoked, _ = _parse_min_ver_gate(raw_tenant)
    branch_revoked, _ = _parse_min_ver_gate(raw_branch)
    return member_revoked, member_min_ver, tenant_revoked, branch_revoked


async def read_membership_gate(
    redis_manager: RedisManager | None,
    *,
    tenant_id: UUID | str,
    user_id: UUID | str,
) -> tuple[bool, int | None]:
    """Read `(is_revoked, min_version)` for a `(tenant_id, user_id)` gate; fails closed."""
    val = (
        await _redis_mget(
            redis_manager,
            [f"tctx:gate:{tenant_id}:{user_id}"],
            detail="Tenant membership revocation store unavailable.",
        )
    )[0]
    return _parse_min_ver_gate(val)


async def set_membership_gate_revoked(
    redis_manager: RedisManager | None,
    *,
    tenant_id: UUID | str,
    user_id: UUID | str,
    ttl_seconds: int,
) -> None:
    await _redis_setex(
        redis_manager,
        key=f"tctx:gate:{tenant_id}:{user_id}",
        value="revoked",
        ttl_seconds=ttl_seconds,
        detail="Tenant membership revocation store unavailable.",
    )


async def set_membership_gate_min_ver(
    redis_manager: RedisManager | None,
    *,
    tenant_id: UUID | str,
    user_id: UUID | str,
    min_version: int,
    ttl_seconds: int,
) -> None:
    await _redis_setex(
        redis_manager,
        key=f"tctx:gate:{tenant_id}:{user_id}",
        value=f"min_ver:{int(min_version)}",
        ttl_seconds=ttl_seconds,
        detail="Tenant membership version store unavailable.",
    )


async def set_tenant_gate(
    redis_manager: RedisManager | None,
    *,
    tenant_id: UUID | str,
    min_version: int | None,
    ttl_seconds: int,
) -> None:
    value = "revoked" if min_version is None else f"min_ver:{int(min_version)}"
    await _redis_setex(
        redis_manager,
        key=f"tctx:tenant_gate:{tenant_id}",
        value=value,
        ttl_seconds=ttl_seconds,
        detail="Tenant lifecycle revocation store unavailable.",
    )


async def set_branch_gate(
    redis_manager: RedisManager | None,
    *,
    branch_id: UUID | str,
    min_version: int | None,
    ttl_seconds: int,
) -> None:
    value = "revoked" if min_version is None else f"min_ver:{int(min_version)}"
    await _redis_setex(
        redis_manager,
        key=f"tctx:branch_gate:{branch_id}",
        value=value,
        ttl_seconds=ttl_seconds,
        detail="Branch lifecycle revocation store unavailable.",
    )


async def set_issued_context_token(
    redis_manager: RedisManager | None,
    *,
    jti: UUID | str,
    ttl_seconds: int,
) -> None:
    await _redis_setex(
        redis_manager,
        key=f"tctx:issued:{jti}",
        value="active",
        ttl_seconds=ttl_seconds,
        detail="Tenant context registry store unavailable.",
    )


async def clear_issued_context_token(
    redis_manager: RedisManager | None,
    *,
    jti: UUID | str,
) -> None:
    client = _require_redis_client(redis_manager)
    try:
        await client.delete(f"tctx:issued:{jti}")
    except (RedisError, OSError, TimeoutError) as exc:
        raise ServiceUnavailableException(
            "Tenant context revocation store unavailable."
        ) from exc


async def populate_context_gates(
    redis_manager: RedisManager | None,
    *,
    jti: UUID | str | None,
    tenant_id: UUID | str,
    user_id: UUID | str,
    membership_version: int,
    hospital_version: int,
    branch_id: UUID | str | None,
    branch_version: int | None,
    gate_ttl_seconds: int,
    issued_ttl_seconds: int,
) -> None:
    """Populate positive Redis context gates atomically after PostgreSQL authorization succeeds."""
    await set_tenant_gate(
        redis_manager,
        tenant_id=tenant_id,
        min_version=hospital_version,
        ttl_seconds=gate_ttl_seconds,
    )
    await set_membership_gate_min_ver(
        redis_manager,
        tenant_id=tenant_id,
        user_id=user_id,
        min_version=membership_version,
        ttl_seconds=gate_ttl_seconds,
    )
    if branch_id is not None and branch_version is not None:
        await set_branch_gate(
            redis_manager,
            branch_id=branch_id,
            min_version=branch_version,
            ttl_seconds=gate_ttl_seconds,
        )
    if jti is not None:
        await set_issued_context_token(
            redis_manager,
            jti=jti,
            ttl_seconds=issued_ttl_seconds,
        )


async def revoke_tenant_context_jti(
    redis_manager: RedisManager | None,
    *,
    jti: UUID | str,
    ttl_seconds: int,
) -> None:
    await clear_issued_context_token(redis_manager, jti=jti)
    await _redis_setex(
        redis_manager,
        key=f"revoked:tctx:{jti}",
        value="1",
        ttl_seconds=ttl_seconds,
        detail="Tenant context revocation store unavailable.",
    )


async def validate_tenant_context_token(
    token: str,
    *,
    actor: ActorContext,
    key_store: JWKSKeyStore,
    redis_manager: RedisManager | None,
    issuer: str = "uhms-tenant",
    audience: str = "uhms-gateway",
    http_client: httpx.AsyncClient | None = None,
    authoritative_verifier: AuthoritativeContextVerifier | None = None,
) -> ActorContext:
    """Validate EdDSA X-Tenant-Context token, session binding, and positive/authoritative Redis gates."""
    if actor.actor_type != "user" or actor.user_id is None or actor.session_id is None:
        raise UnauthenticatedException("Authenticated user session is required for tenant context.")

    try:
        header = jwt.get_unverified_header(token)
    except InvalidTokenError as exc:
        raise ForbiddenException("Invalid tenant context token.", error_code="TENANT_CONTEXT_INVALID") from exc

    kid = header.get("kid")
    if header.get("alg") != "EdDSA" or not isinstance(kid, str) or not kid:
        raise ForbiddenException(
            "Unsupported or missing tenant context signature metadata.",
            error_code="TENANT_CONTEXT_INVALID",
        )

    public_key = await key_store.get_key(kid, client=http_client)
    try:
        payload = decode_eddsa_jwt(
            token,
            public_key=public_key,
            issuer=issuer,
            audience=audience,
            expected_token_type="tenant_context",
            required_claims=(
                "exp",
                "iat",
                "sub",
                "sid",
                "iss",
                "aud",
                "jti",
                "token_type",
                "tenant_id",
                "ver",
                "h_ver",
                "b_ver",
            ),
        )
    except UnauthenticatedException as exc:
        raise ForbiddenException(exc.message, error_code="TENANT_CONTEXT_INVALID") from exc

    try:
        tok_user_id = UUID(str(payload["sub"]))
        tok_session_id = UUID(str(payload["sid"]))
        tenant_id = UUID(str(payload["tenant_id"]))
        raw_branch = payload.get("branch_id")
        branch_id = UUID(str(raw_branch)) if raw_branch is not None else None
        jti = UUID(str(payload["jti"]))
        ver = int(payload["ver"])
        h_ver = int(payload["h_ver"])
        b_ver = int(payload["b_ver"])
        token_exp = int(payload["exp"])
    except (ValueError, TypeError) as exc:
        raise ForbiddenException("Malformed tenant context claims.", error_code="TENANT_CONTEXT_INVALID") from exc

    if ver < 1 or h_ver < 1 or (branch_id is None and b_ver != 0) or (branch_id is not None and b_ver < 1):
        raise ForbiddenException("Invalid tenant context version claims.", error_code="TENANT_CONTEXT_INVALID")

    if tok_user_id != actor.user_id or tok_session_id != actor.session_id:
        raise ForbiddenException(
            "Tenant context does not match authenticated user session.",
            error_code="TENANT_CONTEXT_MISMATCH",
        )

    keys = [
        f"revoked:tctx:{jti}",
        f"tctx:issued:{jti}",
        f"tctx:tenant_gate:{tenant_id}",
        f"tctx:gate:{tenant_id}:{actor.user_id}",
    ]
    if branch_id is not None:
        keys.append(f"tctx:branch_gate:{branch_id}")

    values = await _redis_mget(
        redis_manager,
        keys,
        detail="Tenant context revocation store unavailable.",
    )
    revoked_jti, issued_jti, tenant_gate, member_gate = values[0], values[1], values[2], values[3]
    branch_gate = values[4] if branch_id is not None else None

    if revoked_jti is not None:
        raise ForbiddenException("Tenant context token has been revoked.", error_code="TENANT_CONTEXT_REVOKED")
    if issued_jti is not None and issued_jti != "active":
        raise ForbiddenException("Tenant context token is invalid.", error_code="TENANT_CONTEXT_INVALID")

    miss_tenant = _check_min_ver_gate(
        tenant_gate,
        token_ver=h_ver,
        inactive_code="TENANT_INACTIVE_OR_SUSPENDED",
        inactive_msg="Hospital tenant is inactive or suspended.",
        stale_msg="Tenant context predates lifecycle reactivation and must be re-selected.",
    )
    miss_branch = False
    if branch_id is not None:
        miss_branch = _check_min_ver_gate(
            branch_gate,
            token_ver=b_ver,
            inactive_code="BRANCH_INACTIVE",
            inactive_msg="Selected hospital branch is inactive.",
            stale_msg="Tenant context predates branch reactivation and must be re-selected.",
        )
    miss_member = _check_min_ver_gate(
        member_gate,
        token_ver=ver,
        inactive_code="MEMBERSHIP_REVOKED",
        inactive_msg="Tenant membership has been revoked.",
        stale_msg="Tenant context version is stale and must be re-selected.",
    )

    if issued_jti is None or miss_tenant or miss_branch or miss_member:
        if authoritative_verifier is None:
            raise ForbiddenException(
                "Tenant context state could not be verified.",
                error_code="TENANT_CONTEXT_UNVERIFIED",
            )
        await authoritative_verifier(
            user_id=actor.user_id,
            tenant_id=tenant_id,
            branch_id=branch_id,
            jti=jti,
            membership_version=ver,
            hospital_version=h_ver,
            branch_version=b_ver,
            token_exp=token_exp,
        )

    return ActorContext(
        user_id=actor.user_id,
        session_id=actor.session_id,
        actor_type=actor.actor_type,
        service_name=actor.service_name,
        tenant_id=tenant_id,
        branch_id=branch_id,
        amr=actor.amr,
        correlation_id=actor.correlation_id,
    )


async def revoke_session_in_redis(
    redis_manager: RedisManager | None,
    *,
    session_id: UUID | str,
    ttl_seconds: int,
) -> None:
    """Record a revoked session ID in Redis; fails closed on Redis error."""
    client = _require_redis_client(redis_manager)
    key = f"revoked:sid:{session_id}"
    try:
        await client.setex(key, max(1, ttl_seconds), "1")
    except (RedisError, OSError, TimeoutError) as exc:
        logger.error("Failed to write session revocation to Redis", extra={"error_type": type(exc).__name__})
        raise ServiceUnavailableException("Session revocation store unavailable.") from exc


async def is_session_revoked(
    redis_manager: RedisManager | None,
    *,
    session_id: UUID | str,
) -> bool:
    """Check whether a session is revoked in Redis; fails closed if Redis is unreachable."""
    client = _require_redis_client(redis_manager)
    key = f"revoked:sid:{session_id}"
    try:
        return bool(await client.exists(key))
    except (RedisError, OSError, TimeoutError) as exc:
        logger.error("Failed to read session revocation from Redis", extra={"error_type": type(exc).__name__})
        raise ServiceUnavailableException("Session revocation store unavailable.") from exc


async def enforce_rate_limit(
    redis_manager: RedisManager | None,
    *,
    bucket_key: str,
    max_attempts: int,
    window_seconds: int,
) -> None:
    """Enforce a fixed-window atomic Redis rate limit; fails closed if Redis is unavailable."""
    client = _require_redis_client(redis_manager)
    try:
        current = int(await client.eval(_RATE_LIMIT_LUA, 1, bucket_key, str(window_seconds)))
    except (RedisError, OSError, TimeoutError) as exc:
        logger.error("Rate limit check failed in Redis", extra={"error_type": type(exc).__name__})
        raise ServiceUnavailableException("Rate limit store unavailable.") from exc

    if current > max_attempts:
        raise RateLimitedException()


def extract_bearer_token(header_value: str | None) -> str:
    """Extract a Bearer token from an Authorization header."""
    if not header_value:
        raise UnauthenticatedException("Authentication credentials were not provided.")
    parts = header_value.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise UnauthenticatedException("Invalid authorization header format.")
    return parts[1].strip()


async def get_service_caller(request: Request) -> str:
    """FastAPI dependency validating X-Service-Authorization and returning caller service name."""
    raw_token = request.headers.get(SERVICE_TOKEN_HEADER)
    token = extract_bearer_token(raw_token)
    service_keys: dict[str, Ed25519PublicKey] = getattr(
        request.app.state, "service_public_keys", {}
    )
    key_bindings: dict[str, ServiceKeyBinding] | None = getattr(
        request.app.state, "service_key_bindings", None
    )
    settings = getattr(request.app.state, "settings", None)
    target_service = getattr(settings, "SERVICE_NAME", "")
    issuer = getattr(settings, "SERVICE_TOKEN_ISSUER", "uhms-service")
    return verify_service_token(
        token,
        target_service=target_service,
        public_keys=service_keys,
        issuer=issuer,
        key_bindings=key_bindings,
    )


async def get_current_actor(request: Request) -> ActorContext:
    """FastAPI dependency returning the current ActorContext from request state or context."""
    bound = getattr(request.state, "actor_context", None) or get_actor_context()
    if isinstance(bound, ActorContext):
        return bound
    return ActorContext(
        actor_type="anonymous",
        correlation_id=getattr(request.state, "correlation_id", None) or get_correlation_id(),
    )


async def require_authenticated_user(request: Request) -> ActorContext:
    """FastAPI dependency requiring an authenticated user ActorContext."""
    actor = await get_current_actor(request)
    if actor.actor_type != "user" or actor.user_id is None:
        raise UnauthenticatedException("Authenticated user context is required.")
    return actor


async def require_service_identity(request: Request) -> ActorContext:
    """FastAPI dependency requiring a verified internal service caller with `kid` key binding."""
    caller = await get_service_caller(request)
    correlation_id = getattr(request.state, "correlation_id", None) or get_correlation_id()

    assertion_raw = request.headers.get(ACTOR_ASSERTION_HEADER)
    if assertion_raw:
        token = extract_bearer_token(assertion_raw)
        service_keys: dict[str, Ed25519PublicKey] = getattr(
            request.app.state, "service_public_keys", {}
        )
        key_bindings: dict[str, ServiceKeyBinding] | None = getattr(
            request.app.state, "service_key_bindings", None
        )
        settings = getattr(request.app.state, "settings", None)
        target_service = getattr(settings, "SERVICE_NAME", "")
        actor_issuer = getattr(settings, "ACTOR_ASSERTION_ISSUER", "uhms-gateway")
        actor = verify_actor_assertion(
            token,
            target_service=target_service,
            public_keys=service_keys,
            issuer=actor_issuer,
            key_bindings=key_bindings,
            expected_signer_service=caller,
        )
        return ActorContext(
            user_id=actor.user_id,
            session_id=actor.session_id,
            actor_type=actor.actor_type,
            service_name=caller,
            tenant_id=actor.tenant_id,
            branch_id=actor.branch_id,
            amr=actor.amr,
            mfa_verified_at=actor.mfa_verified_at,
            correlation_id=correlation_id or actor.correlation_id,
        )

    return ActorContext(
        actor_type="service",
        service_name=caller,
        correlation_id=correlation_id,
    )


async def require_tenant_context(request: Request) -> ActorContext:
    """FastAPI dependency requiring a verified tenant_id in ActorContext."""
    actor = await get_current_actor(request)
    if actor.tenant_id is None:
        raise ForbiddenException("Verified tenant context is required.")
    return actor


async def require_branch_context(request: Request) -> ActorContext:
    """FastAPI dependency requiring verified tenant_id and branch_id in ActorContext."""
    actor = await require_tenant_context(request)
    if actor.branch_id is None:
        raise ForbiddenException("Verified branch context is required.")
    return actor


def strip_reserved_identity_headers(headers: dict[str, str]) -> dict[str, str]:
    """Strip client-supplied reserved identity/context headers."""
    return {k: v for k, v in headers.items() if k.lower() not in RESERVED_INTERNAL_HEADERS}


def correlation_header_value(request: Request) -> str | None:
    return (
        getattr(request.state, "correlation_id", None)
        or get_correlation_id()
        or request.headers.get(CORRELATION_ID_HEADER)
    )
