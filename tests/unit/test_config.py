"""Unit tests for centralized configuration and startup validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from config.config import (
    BaseServiceSettings,
    DevelopmentSettings,
    Environment,
    ProductionSettings,
    TestingSettings,
    get_settings,
)

pytestmark = pytest.mark.unit


def test_missing_required_database_credentials_fails_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"):
        monkeypatch.delenv(key, raising=False)

    with pytest.raises(ValidationError):
        BaseServiceSettings(_env_file=None)


def test_invalid_postgres_schema_rejected() -> None:
    with pytest.raises(ValidationError):
        TestingSettings(
            _env_file=None,
            POSTGRES_USER="u",
            POSTGRES_PASSWORD="p",
            POSTGRES_DB="db",
            POSTGRES_SCHEMA="base; DROP SCHEMA public;",
        )


def test_production_rejects_debug_and_weak_passwords() -> None:
    with pytest.raises(ValidationError):
        ProductionSettings(
            _env_file=None,
            POSTGRES_USER="uhms",
            POSTGRES_PASSWORD="StrongPassword!123",
            POSTGRES_DB="uhms",
            DEBUG=True,
        )

    with pytest.raises(ValidationError):
        ProductionSettings(
            _env_file=None,
            POSTGRES_USER="uhms",
            POSTGRES_PASSWORD="changeme",
            POSTGRES_DB="uhms",
            DEBUG=False,
            RABBITMQ_ENABLED=False,
        )


def test_production_rejects_wildcard_cors_with_credentials() -> None:
    with pytest.raises(ValidationError):
        ProductionSettings(
            _env_file=None,
            POSTGRES_USER="uhms",
            POSTGRES_PASSWORD="StrongPassword!123",
            POSTGRES_DB="uhms",
            DEBUG=False,
            RABBITMQ_ENABLED=False,
            CORS_ORIGINS=["*"],
            CORS_ALLOW_CREDENTIALS=True,
        )


def test_cors_origins_parses_csv_and_json() -> None:
    s1 = DevelopmentSettings(
        _env_file=None,
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        CORS_ORIGINS="http://localhost:3000, https://uhms.local",
    )
    assert s1.CORS_ORIGINS == ["http://localhost:3000", "https://uhms.local"]

    s2 = DevelopmentSettings(
        _env_file=None,
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        CORS_ORIGINS='["http://localhost:5173"]',
    )
    assert s2.CORS_ORIGINS == ["http://localhost:5173"]


def test_computed_connection_uris_encode_special_characters() -> None:
    settings = TestingSettings(
        _env_file=None,
        POSTGRES_USER="uhms",
        POSTGRES_PASSWORD="p@ss:word/1",
        POSTGRES_DB="uhms_db",
        POSTGRES_HOST="db.internal",
        POSTGRES_PORT=5432,
        REDIS_HOST="redis.internal",
        REDIS_PASSWORD="r@dis#pass",
        RABBITMQ_USER="mq",
        RABBITMQ_PASSWORD="mq@pass",
        RABBITMQ_HOST="localhost",
        RABBITMQ_VHOST="/uhms",
    )
    assert "p%40ss%3Aword%2F1" in settings.sqlalchemy_database_uri
    assert settings.sqlalchemy_database_uri.startswith("postgresql+asyncpg://")
    assert settings.redis_connection_url == "redis://:r%40dis%23pass@redis.internal:6379/0"
    assert settings.rabbitmq_connection_url == "amqp://mq:mq%40pass@localhost:5672/uhms"


def test_get_settings_selects_environment_class(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    cfg = get_settings(service_name="base", postgres_schema="base")
    assert cfg.APP_ENV == Environment.DEVELOPMENT
    assert isinstance(cfg, DevelopmentSettings)
