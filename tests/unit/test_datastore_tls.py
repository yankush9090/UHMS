"""Verified TLS configuration for PostgreSQL, Redis and RabbitMQ (settings, wiring and a real handshake)."""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import ssl
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

import common.database as database_module
import common.rabbitmq as rabbitmq_module
import common.redis as redis_module
from config.config import DevelopmentSettings, ProductionSettings
from config.tls import build_client_ssl_context
from gateway.config import GatewaySettings

_AMBIENT = ("TLS", "REDIS_", "RABBITMQ_", "DATABASE_URL")


@pytest.fixture(autouse=True)
def _hermetic_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    for name in list(os.environ):
        if any(marker in name for marker in _AMBIENT):
            monkeypatch.delenv(name, raising=False)


def _settings(cls: type = DevelopmentSettings, **overrides: Any):
    values: dict[str, Any] = {
        "POSTGRES_USER": "u",
        "POSTGRES_PASSWORD": "pw-for-tls-tests-0123",  # gitleaks:allow (test-only)
        "POSTGRES_DB": "d",
        "REDIS_ENABLED": True,
        "RABBITMQ_ENABLED": True,
        "RABBITMQ_PASSWORD": "mq-pw-for-tls-tests-0123",  # gitleaks:allow (test-only)
        "_env_file": None,
    }
    values.update(overrides)
    return cls(**values)


# ---------------------------------------------------------------- certificates (test-only, generated on the fly)


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make_ca(cn: str) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = _key()
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _make_server_cert(
    ca: tuple[x509.Certificate, ec.EllipticCurvePrivateKey], dns_name: str
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = _key()
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(dns_name))
        .issuer_name(ca[0].subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
        .sign(ca[1], hashes.SHA256())
    )
    return cert, key


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


async def _tls_echo_server(tmp_path: Path, server_name: str):
    ca = _make_ca("test-ca")
    cert, key = _make_server_cert(ca, server_name)
    (tmp_path / "ca.pem").write_bytes(_pem(ca[0]))
    (tmp_path / "server.pem").write_bytes(_pem(cert))
    (tmp_path / "server.key").write_bytes(_key_pem(key))
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"hello")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx)
    return server, server.sockets[0].getsockname()[1]


# ---------------------------------------------------------------- defaults keep development usable


def test_defaults_are_plaintext_and_need_no_certificates() -> None:
    cfg = _settings()
    assert not (cfg.POSTGRES_TLS_ENABLED or cfg.REDIS_TLS_ENABLED or cfg.RABBITMQ_TLS_ENABLED)
    assert cfg.DATASTORE_TLS_REQUIRED is False
    assert cfg.postgres_ssl_context() is None and cfg.rabbitmq_ssl_context() is None
    assert cfg.redis_tls_kwargs() == {}
    assert cfg.redis_connection_url.startswith("redis://")
    assert cfg.rabbitmq_connection_url.startswith("amqp://")


def test_enabled_tls_uses_secure_schemes_and_verifying_contexts(tmp_path: Path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_bytes(_pem(_make_ca("ca")[0]))
    cfg = _settings(
        POSTGRES_TLS_ENABLED=True,
        POSTGRES_TLS_CA_FILE=str(ca),
        REDIS_TLS_ENABLED=True,
        REDIS_TLS_CA_FILE=str(ca),
        RABBITMQ_TLS_ENABLED=True,
        RABBITMQ_TLS_CA_FILE=str(ca),
    )
    assert cfg.redis_connection_url.startswith("rediss://")
    assert cfg.rabbitmq_connection_url.startswith("amqps://")
    for ctx in (cfg.postgres_ssl_context(), cfg.rabbitmq_ssl_context()):
        assert ctx is not None
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    kwargs = cfg.redis_tls_kwargs()
    assert kwargs["ssl_cert_reqs"] == "required" and kwargs["ssl_check_hostname"] is True
    assert kwargs["ssl_ca_certs"] == str(ca)


def test_there_is_no_option_to_skip_certificate_verification() -> None:
    names = set(DevelopmentSettings.model_fields)
    assert not {n for n in names if "TLS" in n and any(w in n for w in ("VERIFY", "INSECURE", "SKIP", "NOVERIFY"))}


def test_blank_certificate_paths_from_compose_are_treated_as_unset() -> None:
    cfg = _settings(POSTGRES_TLS_ENABLED=True, POSTGRES_TLS_CA_FILE="", REDIS_TLS_CA_FILE="  ")
    assert cfg.POSTGRES_TLS_CA_FILE is None and cfg.REDIS_TLS_CA_FILE is None
    assert cfg.postgres_ssl_context() is not None  # falls back to the system trust store


# ---------------------------------------------------------------- fail closed


@pytest.mark.parametrize(
    ("enabled_flag", "message"),
    [
        ("POSTGRES_TLS_ENABLED", "POSTGRES_TLS_ENABLED must be true"),
        ("REDIS_TLS_ENABLED", "REDIS_TLS_ENABLED must be true"),
        ("RABBITMQ_TLS_ENABLED", "RABBITMQ_TLS_ENABLED must be true"),
    ],
)
def test_required_tls_rejects_a_plaintext_datastore(enabled_flag: str, message: str) -> None:
    all_on = {"POSTGRES_TLS_ENABLED": True, "REDIS_TLS_ENABLED": True, "RABBITMQ_TLS_ENABLED": True}
    all_on[enabled_flag] = False
    with pytest.raises(ValidationError, match=message):
        _settings(DATASTORE_TLS_REQUIRED=True, **all_on)


def test_required_tls_accepts_a_complete_configuration() -> None:
    cfg = _settings(
        DATASTORE_TLS_REQUIRED=True,
        POSTGRES_TLS_ENABLED=True,
        REDIS_TLS_ENABLED=True,
        RABBITMQ_TLS_ENABLED=True,
    )
    assert cfg.DATASTORE_TLS_REQUIRED


def test_required_tls_ignores_disabled_datastores_and_the_gatewys_absent_database() -> None:
    gateway = _settings(
        GatewaySettings,
        DATASTORE_TLS_REQUIRED=True,
        REDIS_TLS_ENABLED=True,
        RABBITMQ_ENABLED=False,
    )
    assert gateway.POSTGRES_TLS_ENABLED is False
    migrate = _settings(
        DATASTORE_TLS_REQUIRED=True,
        POSTGRES_TLS_ENABLED=True,
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
    )
    assert migrate.REDIS_TLS_ENABLED is False


def test_production_settings_enforce_the_requirement() -> None:
    with pytest.raises(ValidationError, match="POSTGRES_TLS_ENABLED must be true"):
        _settings(ProductionSettings, DATASTORE_TLS_REQUIRED=True, REDIS_ENABLED=False, RABBITMQ_ENABLED=False)


@pytest.mark.parametrize("store", ["POSTGRES", "REDIS", "RABBITMQ"])
def test_missing_ca_file_fails_closed(store: str, tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match=f"{store}_TLS_CA_FILE .* is not a file"):
        _settings(**{f"{store}_TLS_ENABLED": True, f"{store}_TLS_CA_FILE": str(tmp_path / "missing.pem")})


def test_client_certificate_and_key_must_be_given_together(tmp_path: Path) -> None:
    cert = tmp_path / "client.pem"
    cert.write_bytes(b"x")
    with pytest.raises(ValidationError, match="must be set together"):
        _settings(POSTGRES_TLS_ENABLED=True, POSTGRES_TLS_CLIENT_CERT_FILE=str(cert))


@pytest.mark.parametrize(
    ("override", "scheme"),
    [({"REDIS_URL": "redis://redis:6379/0"}, "rediss://"), ({"RABBITMQ_URL": "amqp://u:p@mq/"}, "amqps://")],
)
def test_plaintext_url_overrides_cannot_downgrade_required_tls(override: dict[str, str], scheme: str) -> None:
    with pytest.raises(ValidationError, match=scheme):
        _settings(
            DATASTORE_TLS_REQUIRED=True,
            POSTGRES_TLS_ENABLED=True,
            REDIS_TLS_ENABLED=True,
            RABBITMQ_TLS_ENABLED=True,
            **override,
        )


# ---------------------------------------------------------------- the clients actually receive the TLS settings


def test_database_manager_passes_the_ssl_context_to_asyncpg(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(database_module, "create_async_engine", lambda uri, **kw: captured.update(kw) or object())
    cfg = _settings(POSTGRES_TLS_ENABLED=True, POSTGRES_SCHEMA="base")
    database_module.DatabaseManager(cfg).connect()
    ctx = captured["connect_args"]["ssl"]
    assert isinstance(ctx, ssl.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_database_manager_without_tls_passes_no_ssl(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(database_module, "create_async_engine", lambda uri, **kw: captured.update(kw) or object())
    database_module.DatabaseManager(_settings(POSTGRES_SCHEMA="base")).connect()
    assert "ssl" not in captured["connect_args"]


async def test_redis_manager_connects_with_verified_tls(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_bytes(_pem(_make_ca("ca")[0]))
    captured: dict[str, Any] = {}

    class _Client:
        async def ping(self) -> bool:
            return True

    def fake_from_url(url: str, **kw: Any) -> _Client:
        captured.update(kw, url=url)
        return _Client()

    monkeypatch.setattr(redis_module.Redis, "from_url", staticmethod(fake_from_url))
    manager = redis_module.RedisManager(_settings(REDIS_TLS_ENABLED=True, REDIS_TLS_CA_FILE=str(ca)))
    await manager.connect()
    assert captured["url"].startswith("rediss://")
    assert captured["ssl_cert_reqs"] == "required" and captured["ssl_check_hostname"] is True
    assert captured["ssl_ca_certs"] == str(ca)


async def test_rabbitmq_manager_connects_with_verified_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_connect_robust(url: str, **kw: Any) -> None:
        captured.update(kw, url=url)
        raise OSError("stop after capturing")

    monkeypatch.setattr(rabbitmq_module.aio_pika, "connect_robust", fake_connect_robust)
    await rabbitmq_module.RabbitMQManager(_settings(RABBITMQ_TLS_ENABLED=True)).connect()
    assert captured["url"].startswith("amqps://")
    ctx = captured["ssl_context"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True


# ---------------------------------------------------------------- real handshakes prove verification is enforced


async def test_handshake_succeeds_with_the_right_ca_and_hostname(tmp_path: Path) -> None:
    server, port = await _tls_echo_server(tmp_path, "localhost")
    async with server:
        ctx = build_client_ssl_context(str(tmp_path / "ca.pem"))
        reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname="localhost")
        assert await reader.read(5) == b"hello"
        writer.close()


async def test_handshake_fails_for_an_untrusted_ca(tmp_path: Path) -> None:
    server, port = await _tls_echo_server(tmp_path, "localhost")
    other_ca = tmp_path / "other-ca.pem"
    other_ca.write_bytes(_pem(_make_ca("some-other-ca")[0]))
    async with server:
        ctx = build_client_ssl_context(str(other_ca))
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname="localhost")


async def test_handshake_fails_for_a_hostname_mismatch(tmp_path: Path) -> None:
    server, port = await _tls_echo_server(tmp_path, "localhost")
    async with server:
        ctx = build_client_ssl_context(str(tmp_path / "ca.pem"))
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.open_connection(
                "127.0.0.1", port, ssl=ctx, server_hostname=str(ipaddress.ip_address("127.0.0.1"))
            )
