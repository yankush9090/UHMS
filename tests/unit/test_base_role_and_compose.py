"""BASE service least-privilege role, sequential migrations and production compose dependency behaviour."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from config.config import Environment
from services.base.config import BaseServiceAppSettings

ROOT = Path(__file__).resolve().parents[2]
ADMIN_PW = "Ad-1b8e4f7a0c3d5926e8"  # test-only values, never real credentials
BASE_PW = "Bs-77c2e9a41d03f6580b"

_AMBIENT = ("PASSWORD", "BASE_DB", "SECRETS_DIR", "PROCESS_ROLE", "TLS")


@pytest.fixture(autouse=True)
def _hermetic_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    for name in list(os.environ):
        if any(marker in name for marker in _AMBIENT):
            monkeypatch.delenv(name, raising=False)


def _base(**overrides: Any) -> BaseServiceAppSettings:
    values: dict[str, Any] = {
        "APP_ENV": Environment.PRODUCTION,
        "DEBUG": False,
        "POSTGRES_USER": "svc_base",
        "POSTGRES_PASSWORD": BASE_PW,
        "POSTGRES_DB": "uhms",
        "REDIS_ENABLED": False,
        "RABBITMQ_ENABLED": False,
        "CORS_ORIGINS": ["https://uhms.example.org"],
        "_env_file": None,
    }
    values.update(overrides)
    return BaseServiceAppSettings(**values)


# ------------------------------------------------------------------------------------ settings


def test_development_defaults_stay_usable_without_a_base_role_password() -> None:
    cfg = BaseServiceAppSettings(
        APP_ENV=Environment.DEVELOPMENT,
        POSTGRES_USER="postgres",
        POSTGRES_PASSWORD="dev",
        POSTGRES_DB="uhms",
        _env_file=None,
    )
    assert cfg.BASE_DB_ROLE == "svc_base" and cfg.SERVICE_NAME == "base" and cfg.POSTGRES_SCHEMA == "base"


def test_production_serving_process_uses_the_dedicated_role() -> None:
    assert _base().POSTGRES_USER == _base().BASE_DB_ROLE == "svc_base"


@pytest.mark.parametrize("admin_name", ["postgres", "uhms_admin", "svc_auth"])
def test_production_serving_process_refuses_any_other_identity(admin_name: str) -> None:
    with pytest.raises(ValidationError, match="dedicated role 'svc_base'"):
        _base(POSTGRES_USER=admin_name)


def test_production_migrate_process_requires_a_strong_distinct_base_password() -> None:
    ok = _base(PROCESS_ROLE="migrate", POSTGRES_USER="uhms_admin", POSTGRES_PASSWORD=ADMIN_PW, BASE_DB_PASSWORD=BASE_PW)
    assert ok.BASE_DB_PASSWORD == BASE_PW
    common = {"PROCESS_ROLE": "migrate", "POSTGRES_USER": "uhms_admin", "POSTGRES_PASSWORD": ADMIN_PW}
    with pytest.raises(ValidationError, match="BASE_DB_PASSWORD is required"):
        _base(**common)
    for bad in ("short", "uhms_svc_base_dev_password_change_me", "password", ADMIN_PW):
        with pytest.raises(ValidationError, match="BASE_DB_PASSWORD"):
            _base(**common, BASE_DB_PASSWORD=bad)


# ------------------------------------------------------------------------------------ migration


def _load_migration() -> Any:
    path = ROOT / "backend/services/base/migrations/versions/0002_base_runtime_role.py"
    spec = importlib.util.spec_from_file_location("base_0002", path)
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def test_runtime_role_migration_is_new_and_chains_after_the_applied_one() -> None:
    mod = _load_migration()
    assert mod.down_revision == "0001_initial_base_schema" and mod.revision == "0002_base_runtime_role"
    versions = sorted(p.name for p in (ROOT / "backend/services/base/migrations/versions").glob("0*.py"))
    assert versions == ["0001_initial_base_schema.py", "0002_base_runtime_role.py"]


def test_runtime_role_migration_grants_nothing_but_login_and_schema_usage() -> None:
    sql = (ROOT / "backend/services/base/migrations/versions/0002_base_runtime_role.py").read_text()
    for attribute in ("NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOREPLICATION", "NOBYPASSRLS"):
        assert attribute in sql
    grants = re.findall(r"GRANT [^;\"]+", sql)
    assert grants == ["GRANT USAGE ON SCHEMA base TO {_ROLE}"]
    assert "ALTER DEFAULT PRIVILEGES" not in sql and "OWNER" not in sql.upper().replace("NOCREATEROLE", "")


# ------------------------------------------------------------------------------------ compose


def _compose(name: str) -> dict[str, Any]:
    return yaml.safe_load((ROOT / name).read_text())["services"]


def _deps(service: dict[str, Any]) -> dict[str, Any]:
    deps = service.get("depends_on", {})
    return {k: v for k, v in deps.items()} if isinstance(deps, dict) else {k: {} for k in deps}


CHAIN = ["base-migrate", "auth-migrate", "tenant-migrate", "authorization-migrate", "platform-migrate"]
SERVICE_OF = {
    "base-migrate": "base-service",
    "auth-migrate": "auth-service",
    "tenant-migrate": "tenant-service",
    "authorization-migrate": "authorization-service",
    "platform-migrate": "platform-service",
}


@pytest.mark.parametrize("compose_file", ["docker-compose.yml", "docker-compose.prod.yml"])
def test_migrations_run_strictly_in_sequence_and_each_service_waits_for_its_own(compose_file: str) -> None:
    services = _compose(compose_file)
    for previous, current in zip(CHAIN, CHAIN[1:], strict=False):
        dep = _deps(services[current]).get(previous)
        assert dep and dep["condition"] == "service_completed_successfully", f"{current} must wait for {previous}"
    for migrate, service in SERVICE_OF.items():
        dep = _deps(services[service]).get(migrate)
        assert dep and dep["condition"] == "service_completed_successfully"
        assert "alembic" not in " ".join(map(str, services[service]["command"])), "services must not migrate"
    assert not _deps(services["base-migrate"]).get("auth-migrate")  # chain starts at base, no cycle


@pytest.mark.parametrize("compose_file", ["docker-compose.yml", "docker-compose.prod.yml"])
def test_base_service_never_receives_the_administrator_identity(compose_file: str) -> None:
    services = _compose(compose_file)
    env = services["base-service"]["environment"]
    assert "svc_base" in str(env["POSTGRES_USER"])
    assert "BASE_DB_PASSWORD" in str(env.get("POSTGRES_PASSWORD", "")) or compose_file.endswith("prod.yml")
    assert "MIGRATION_DATABASE_URL" not in env
    secrets = [s if isinstance(s, str) else s["source"] for s in services["base-service"].get("secrets", [])]
    assert "postgres_admin_password" not in secrets
    migrate_env = services["base-migrate"]["environment"]
    assert "BASE_DB_PASSWORD" in str(migrate_env) or any(
        (s if isinstance(s, str) else s["source"]) == "base_db_password" for s in services["base-migrate"]["secrets"]
    )


def test_production_base_file_has_no_optional_dependencies_and_no_bundled_datastores() -> None:
    services = _compose("docker-compose.prod.yml")
    assert not {"postgres", "redis", "rabbitmq"} & set(services)
    for name, service in services.items():
        for dep, spec in _deps(service).items():
            assert dep in services, f"{name} depends on {dep}, which only exists with the infra overlay"
            assert spec.get("required", True) is True


def test_infra_overlay_makes_every_datastore_dependency_a_hard_requirement() -> None:
    overlay = _compose("docker-compose.prod.infra.yml")
    assert {"postgres", "redis", "rabbitmq"} <= set(overlay)
    for migrate in CHAIN:
        assert _deps(overlay[migrate])["postgres"] == {"condition": "service_healthy"}
    for service in [*SERVICE_OF.values(), "gateway"]:
        assert _deps(overlay[service])["redis"] == {"condition": "service_healthy"}
    for service in SERVICE_OF.values():
        assert _deps(overlay[service])["rabbitmq"] == {"condition": "service_healthy"}
    for name, svc in overlay.items():
        for spec in _deps(svc).values():
            assert spec.get("required", True) is True, name
    assert not any("profiles" in svc for svc in overlay.values())


def test_production_compose_requires_datastore_tls_by_default() -> None:
    env = _compose("docker-compose.prod.yml")["auth-service"]["environment"]
    assert env["DATASTORE_TLS_REQUIRED"].endswith(":-true}")
    assert env["POSTGRES_TLS_ENABLED"].endswith(":-true}}")
    assert env["REDIS_TLS_ENABLED"].endswith(":-true}}") and env["RABBITMQ_TLS_ENABLED"].endswith(":-true}}")
