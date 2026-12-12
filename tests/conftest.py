"""Shared pytest fixtures and test environment defaults."""

from __future__ import annotations

import os
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

# Provide safe defaults for isolated unit tests when .env is not present.
os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("POSTGRES_HOST", "localhost")
os.environ.setdefault("POSTGRES_PORT", "5432")
os.environ.setdefault("POSTGRES_USER", "uhms_test")
os.environ.setdefault("POSTGRES_PASSWORD", "uhms_test_password")
os.environ.setdefault("POSTGRES_DB", "uhms_test")
os.environ.setdefault("POSTGRES_SCHEMA", "base")
os.environ.setdefault("REDIS_ENABLED", "false")
os.environ.setdefault("RABBITMQ_ENABLED", "false")

from config.config import TestingSettings, clear_settings_cache
from services.base.main import create_base_app


@pytest.fixture(autouse=True)
def _reset_settings_cache() -> Generator[None, None, None]:
    clear_settings_cache()
    yield
    clear_settings_cache()


@pytest.fixture
def test_settings() -> TestingSettings:
    """Return isolated TestingSettings with external brokers disabled."""
    return TestingSettings(
        _env_file=None,
        POSTGRES_USER="uhms_test",
        POSTGRES_PASSWORD="uhms_test_password",
        POSTGRES_DB="uhms_test",
        POSTGRES_SCHEMA="base",
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
    )


@pytest.fixture
def base_client(test_settings: TestingSettings) -> Generator[TestClient, None, None]:
    """FastAPI TestClient for the BASE service without external network calls."""
    app = create_base_app(settings=test_settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
