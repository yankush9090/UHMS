"""Production configuration guards: Platform DB passwords, migrate-only role, mounted secrets directory."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from pydantic_settings import SettingsConfigDict

from common.app import create_service_app
from common.security import generate_ed25519_keypair
import config.config as cfg_module
from services.auth.config import AuthSettings
from services.authorization.config import AuthorizationSettings
from services.platform.config import PlatformSettings
from services.tenant.config import TenantSettings

_AMBIENT_SECRET_MARKERS = ("PASSWORD", "PEM", "ENCRYPTION_KEY", "PUBLIC_KEYS_JSON", "SECRETS_DIR", "PROCESS_ROLE")


@pytest.fixture(autouse=True)
def _hermetic_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ignore credentials injected by the surrounding CI / test container.

    Environment variables outrank secret files, so ambient values (for example the
    isolated test stack's DB passwords) would otherwise mask what these tests assert.
    """
    import os

    for name in list(os.environ):
        if any(marker in name for marker in _AMBIENT_SECRET_MARKERS):
            monkeypatch.delenv(name, raising=False)


RUNTIME_PW = "Rt-9f3b7c1e4a6d2058b1"  # test-only values, never real credentials
INTERNAL_PW = "In-62d0a8c5e7f19b43d7"
ADMIN_PW = "Ad-1b8e4f7a0c3d5926e8"
ENV_PW = "Env-Wins-0123456789ab"  # gitleaks:allow (test-only value)


def _prod_base(**overrides: object) -> dict[str, object]:
    private_pem, public_pem = generate_ed25519_keypair()
    values: dict[str, object] = {
        "APP_ENV": "production",
        "DEBUG": False,
        "POSTGRES_USER": "svc_platform_runtime",
        "POSTGRES_PASSWORD": RUNTIME_PW,
        "POSTGRES_DB": "uhms",
        "REDIS_ENABLED": False,
        "RABBITMQ_ENABLED": False,
        "SERVICE_PRIVATE_KEY_PEM": private_pem,
        "SERVICE_PUBLIC_KEYS_JSON": json.dumps({"svc-platform-v1": public_pem}),
        "PLATFORM_RUNTIME_DB_PASSWORD": RUNTIME_PW,
        "PLATFORM_INTERNAL_DB_PASSWORD": INTERNAL_PW,
        "_env_file": None,
    }
    values.update(overrides)
    return values


def _platform(**overrides: object) -> PlatformSettings:
    return PlatformSettings(**_prod_base(**overrides))


def _without(values: dict[str, object], *names: str) -> dict[str, object]:
    """Omit keys entirely (an explicit init kwarg, even None, would take precedence over secret files)."""
    return {k: v for k, v in values.items() if k not in names}


# ---------------------------------------------------------------------------------------------------------------
# Platform production DB password guard
# ---------------------------------------------------------------------------------------------------------------


def test_platform_production_accepts_strong_distinct_role_passwords() -> None:
    cfg = _platform()
    assert cfg.PLATFORM_RUNTIME_DB_PASSWORD == RUNTIME_PW
    assert cfg.PLATFORM_INTERNAL_DB_PASSWORD == INTERNAL_PW


@pytest.mark.parametrize("field", ["PLATFORM_RUNTIME_DB_PASSWORD", "PLATFORM_INTERNAL_DB_PASSWORD"])
@pytest.mark.parametrize("bad", [None, "", "   "])
def test_platform_production_rejects_missing_passwords(field: str, bad: str | None) -> None:
    with pytest.raises(ValidationError, match=f"{field} is required in production"):
        _platform(**{field: bad})


@pytest.mark.parametrize("field", ["PLATFORM_RUNTIME_DB_PASSWORD", "PLATFORM_INTERNAL_DB_PASSWORD"])
@pytest.mark.parametrize(
    "bad",
    [
        "uhms_svc_platform_runtime_dev_password_change_me",  # docker-compose.yml development default
        "uhms_svc_platform_internal_dev_password_change_me",  # docker-compose.yml development default
        "ChangeMe-ChangeMe-ChangeMe",
        "my-example-password-1234",
        "postgres",
        "password",
    ],
)
def test_platform_production_rejects_placeholders_and_weak_values(field: str, bad: str) -> None:
    with pytest.raises(ValidationError, match=field):
        _platform(**{field: bad})


def test_platform_production_rejects_short_passwords() -> None:
    with pytest.raises(ValidationError, match="at least 12 characters"):
        _platform(PLATFORM_INTERNAL_DB_PASSWORD="Sh0rt-pw")


def test_platform_production_rejects_identical_runtime_and_internal_passwords() -> None:
    with pytest.raises(ValidationError, match="must be distinct"):
        _platform(PLATFORM_INTERNAL_DB_PASSWORD=RUNTIME_PW)


def test_platform_production_never_substitutes_the_admin_password() -> None:
    """A missing role password must fail, never silently fall back to POSTGRES_PASSWORD."""
    with pytest.raises(ValidationError, match="PLATFORM_RUNTIME_DB_PASSWORD is required"):
        _platform(PLATFORM_RUNTIME_DB_PASSWORD=None, POSTGRES_PASSWORD=ADMIN_PW)


def test_platform_development_defaults_and_placeholders_are_preserved() -> None:
    cfg = PlatformSettings(
        APP_ENV="development",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="dev-admin",
        POSTGRES_DB="uhms",
        PLATFORM_RUNTIME_DB_PASSWORD="uhms_svc_platform_runtime_dev_password_change_me",
        PLATFORM_INTERNAL_DB_PASSWORD="uhms_svc_platform_internal_dev_password_change_me",
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
        _env_file=None,
    )
    assert cfg.SERVICE_PRIVATE_KEY_PEM  # development still auto-generates an ephemeral key
    # ...and development with no role passwords at all still loads (unchanged behaviour).
    PlatformSettings(
        APP_ENV="development",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="dev-admin",
        POSTGRES_DB="uhms",
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
        _env_file=None,
    )


def test_platform_runtime_and_internal_roles_remain_distinct_users() -> None:
    with pytest.raises(ValidationError, match="must be distinct roles"):
        _platform(PLATFORM_RUNTIME_DB_USER="svc_x", PLATFORM_INTERNAL_DB_USER="svc_x")


# ---------------------------------------------------------------------------------------------------------------
# Migrate-only process role
# ---------------------------------------------------------------------------------------------------------------


def _migrate_platform(**overrides: object) -> PlatformSettings:
    base = _prod_base(PROCESS_ROLE="migrate", SERVICE_PRIVATE_KEY_PEM=None, SERVICE_PUBLIC_KEYS_JSON=None)
    base.update(overrides)
    return PlatformSettings(**base)


def test_migrate_role_does_not_require_runtime_keys_but_still_validates_db_passwords() -> None:
    cfg = _migrate_platform()
    assert cfg.PROCESS_ROLE == "migrate"
    assert cfg.SERVICE_PRIVATE_KEY_PEM is None  # nothing generated or substituted in production
    with pytest.raises(ValidationError, match="PLATFORM_RUNTIME_DB_PASSWORD"):
        _migrate_platform(PLATFORM_RUNTIME_DB_PASSWORD="uhms_svc_platform_runtime_dev_password_change_me")
    with pytest.raises(ValidationError, match="PLATFORM_INTERNAL_DB_PASSWORD is required"):
        _migrate_platform(PLATFORM_INTERNAL_DB_PASSWORD=None)


def test_serve_role_still_requires_runtime_keys_in_production() -> None:
    with pytest.raises(ValidationError, match="SERVICE_PRIVATE_KEY_PEM is required"):
        _platform(SERVICE_PRIVATE_KEY_PEM=None)
    with pytest.raises(ValidationError, match="SERVICE_PUBLIC_KEYS_JSON is required"):
        _platform(SERVICE_PUBLIC_KEYS_JSON=None)


def test_auth_tenant_authorization_serve_role_keeps_production_key_requirements() -> None:
    common = {
        "APP_ENV": "production",
        "POSTGRES_USER": "u",
        "POSTGRES_PASSWORD": ADMIN_PW,
        "POSTGRES_DB": "uhms",
        "REDIS_ENABLED": False,
        "RABBITMQ_ENABLED": False,
        "_env_file": None,
    }
    with pytest.raises(ValidationError, match="AUTH_JWT_PRIVATE_KEY_PEM is required"):
        AuthSettings(**common)
    with pytest.raises(ValidationError, match="TENANT_JWT_PRIVATE_KEY_PEM is required"):
        TenantSettings(**common, TENANT_RUNTIME_DB_PASSWORD=RUNTIME_PW, TENANT_INTERNAL_DB_PASSWORD=INTERNAL_PW)
    with pytest.raises(ValidationError, match="SERVICE_PRIVATE_KEY_PEM is required"):
        AuthorizationSettings(
            **common,
            AUTHZ_RUNTIME_DB_PASSWORD="a" * 16,
            AUTHZ_INTERNAL_DB_PASSWORD="b" * 16,
            AUTHZ_PLATFORM_DB_PASSWORD="c" * 16,
        )


def test_auth_tenant_authorization_migrate_role_needs_no_runtime_keys() -> None:
    common = {
        "APP_ENV": "production",
        "PROCESS_ROLE": "migrate",
        "POSTGRES_USER": "u",
        "POSTGRES_PASSWORD": ADMIN_PW,
        "POSTGRES_DB": "uhms",
        "REDIS_ENABLED": False,
        "RABBITMQ_ENABLED": False,
        "_env_file": None,
    }
    AuthSettings(**common)
    TenantSettings(**common, TENANT_RUNTIME_DB_PASSWORD=RUNTIME_PW, TENANT_INTERNAL_DB_PASSWORD=INTERNAL_PW)
    AuthorizationSettings(
        **common,
        AUTHZ_RUNTIME_DB_PASSWORD="a" * 16,
        AUTHZ_INTERNAL_DB_PASSWORD="b" * 16,
        AUTHZ_PLATFORM_DB_PASSWORD="c" * 16,
    )
    # Tenant/Authorization still require their DB role passwords in migrate mode.
    with pytest.raises(ValidationError, match="TENANT_RUNTIME_DB_PASSWORD is required"):
        TenantSettings(**common)
    with pytest.raises(ValidationError, match="AUTHZ_RUNTIME_DB_PASSWORD is required"):
        AuthorizationSettings(**common)


def test_migrate_role_can_never_back_a_serving_app() -> None:
    cfg = cfg_module.TestingSettings(PROCESS_ROLE="migrate", POSTGRES_PASSWORD=ADMIN_PW, _env_file=None)
    with pytest.raises(RuntimeError, match="PROCESS_ROLE"):
        create_service_app(cfg)


def test_process_role_rejects_unknown_values() -> None:
    with pytest.raises(ValidationError):
        cfg_module.TestingSettings(PROCESS_ROLE="anything-else", POSTGRES_PASSWORD=ADMIN_PW, _env_file=None)


# ---------------------------------------------------------------------------------------------------------------
# Mounted secrets directory (pydantic secrets_dir)
# ---------------------------------------------------------------------------------------------------------------


def _with_secrets_dir(path: Path | str) -> type[PlatformSettings]:
    class _S(PlatformSettings):
        model_config = SettingsConfigDict(**{**PlatformSettings.model_config, "secrets_dir": str(path)})

    return _S


def test_secret_files_supply_values_and_trailing_newline_is_stripped(tmp_path: Path) -> None:
    (tmp_path / "PLATFORM_RUNTIME_DB_PASSWORD").write_text(RUNTIME_PW + "\n")
    (tmp_path / "platform_internal_db_password").write_text(INTERNAL_PW)  # case-insensitive file names
    (tmp_path / "UNRELATED_FILE").write_text("ignored")
    cfg = _with_secrets_dir(tmp_path)(**_without(_prod_base(), "PLATFORM_RUNTIME_DB_PASSWORD", "PLATFORM_INTERNAL_DB_PASSWORD"))
    assert cfg.PLATFORM_RUNTIME_DB_PASSWORD == RUNTIME_PW
    assert cfg.PLATFORM_INTERNAL_DB_PASSWORD == INTERNAL_PW


def test_missing_secret_file_fails_closed_in_production(tmp_path: Path) -> None:
    (tmp_path / "PLATFORM_RUNTIME_DB_PASSWORD").write_text(RUNTIME_PW)
    with pytest.raises(ValidationError, match="PLATFORM_INTERNAL_DB_PASSWORD is required"):
        _with_secrets_dir(tmp_path)(**_without(_prod_base(), "PLATFORM_RUNTIME_DB_PASSWORD", "PLATFORM_INTERNAL_DB_PASSWORD"))


def test_missing_secrets_directory_fails_closed_in_production(tmp_path: Path) -> None:
    with pytest.warns(UserWarning):  # pydantic-settings itself only warns
        with pytest.raises(ValidationError, match="is not a directory"):
            _with_secrets_dir(tmp_path / "does-not-exist")(**_prod_base())


def test_environment_value_overrides_secret_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Documented precedence: env > secret file. Deployments must therefore not set secret names in `environment:`."""
    (tmp_path / "PLATFORM_RUNTIME_DB_PASSWORD").write_text(RUNTIME_PW)
    monkeypatch.setenv("PLATFORM_RUNTIME_DB_PASSWORD", ENV_PW)
    kwargs = _prod_base(PLATFORM_RUNTIME_DB_PASSWORD=None)
    kwargs.pop("PLATFORM_RUNTIME_DB_PASSWORD")
    cfg = _with_secrets_dir(tmp_path)(**kwargs)
    assert cfg.PLATFORM_RUNTIME_DB_PASSWORD == ENV_PW
