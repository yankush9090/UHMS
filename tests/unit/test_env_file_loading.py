"""Backend env-file loading: location, precedence, production isolation and fail-clear behaviour."""

from __future__ import annotations

from pathlib import Path

import pytest

import config.config as cfg
from config.config import (
    BACKEND_DIR,
    ConfigurationError,
    DevelopmentSettings,
    ProductionSettings,
    clear_settings_cache,
    get_settings,
    load_settings,
    resolve_env_file,
)

_REQUIRED = {
    "POSTGRES_USER": "u_file",
    "POSTGRES_PASSWORD": "file-password-0123456789",
    "POSTGRES_DB": "db_file",
    "REDIS_ENABLED": "false",
    "RABBITMQ_ENABLED": "false",
}


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start from an environment with none of the variables these tests control."""
    for name in (*_REQUIRED, "APP_ENV", "UHMS_ENV_FILE", "UHMS_SECRETS_DIR", "LOG_LEVEL", "DEBUG"):
        monkeypatch.delenv(name, raising=False)
    clear_settings_cache()


def _write_env(path: Path, **values: str) -> Path:
    path.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")
    return path


def test_default_env_file_is_backend_dir_not_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert cfg.DEFAULT_ENV_FILE == BACKEND_DIR / ".env"
    assert (BACKEND_DIR / "config").is_dir()
    # A stray .env in the working directory (e.g. the repository root) must be ignored.
    _write_env(tmp_path / ".env", **_REQUIRED)
    monkeypatch.chdir(tmp_path)
    assert resolve_env_file() in (None, cfg.DEFAULT_ENV_FILE)
    assert resolve_env_file() != tmp_path / ".env"


def test_override_file_must_exist(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("UHMS_ENV_FILE", str(tmp_path / "missing.env"))
    with pytest.raises(ConfigurationError, match="does not exist"):
        resolve_env_file()


def test_override_file_is_used(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _write_env(tmp_path / "custom.env", **_REQUIRED)
    monkeypatch.setenv("UHMS_ENV_FILE", str(path))
    assert resolve_env_file() == path


def test_process_environment_overrides_dotenv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _write_env(tmp_path / "b.env", **_REQUIRED, LOG_LEVEL="ERROR")
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    settings = DevelopmentSettings(_env_file=path)
    assert settings.POSTGRES_USER == "u_file"  # from the file
    assert settings.LOG_LEVEL == "WARNING"  # process environment wins


def test_dotenv_is_ignored_in_production(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _write_env(tmp_path / "b.env", **_REQUIRED)
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(Exception) as excinfo:  # required POSTGRES_* only exist in the (ignored) file
        ProductionSettings(_env_file=path)
    assert "POSTGRES_USER" in str(excinfo.value)


def test_production_never_takes_values_from_dotenv_even_when_process_env_is_partial(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = _write_env(tmp_path / "b.env", **_REQUIRED, DEBUG="true")
    for name, value in (("APP_ENV", "production"), ("POSTGRES_USER", "svc"), ("POSTGRES_DB", "uhms")):
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("POSTGRES_PASSWORD", "Prod-Only-Pw-9f3b7c1e4a6d")
    monkeypatch.setenv("REDIS_ENABLED", "false")
    monkeypatch.setenv("RABBITMQ_ENABLED", "false")
    settings = ProductionSettings(_env_file=path)
    assert settings.POSTGRES_PASSWORD == "Prod-Only-Pw-9f3b7c1e4a6d"
    assert settings.DEBUG is False  # the file's DEBUG=true was not read


def test_production_flag_found_only_in_dotenv_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _write_env(tmp_path / "b.env", APP_ENV="production", **_REQUIRED)
    monkeypatch.setenv("UHMS_ENV_FILE", str(path))
    with pytest.raises(ConfigurationError, match="only in a dotenv file"):
        get_settings()


def test_missing_required_values_fail_clearly_without_leaking_values(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _write_env(tmp_path / "b.env", POSTGRES_PASSWORD="super-secret-value-123", REDIS_ENABLED="false")
    monkeypatch.setenv("UHMS_ENV_FILE", str(path))
    with pytest.raises(ConfigurationError) as excinfo:
        get_settings()
    message = str(excinfo.value)
    assert "POSTGRES_USER" in message and "POSTGRES_DB" in message
    assert "missing" in message and "backend/.env.example" in message
    assert "super-secret-value-123" not in message


def test_invalid_value_is_reported_by_name(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _write_env(tmp_path / "b.env", **_REQUIRED, LOG_LEVEL="LOUD")
    monkeypatch.setenv("UHMS_ENV_FILE", str(path))
    with pytest.raises(ConfigurationError, match="LOG_LEVEL"):
        get_settings()


def test_load_settings_wraps_only_validation_errors() -> None:
    settings = load_settings(
        DevelopmentSettings,
        _env_file=None,
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p-0123456789abcdef",  # gitleaks:allow (test-only synthetic value)
        POSTGRES_DB="d",
    )
    assert settings.POSTGRES_DB == "d"
