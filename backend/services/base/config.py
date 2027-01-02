"""Configuration loader for the BASE service."""
from __future__ import annotations

from functools import lru_cache
from typing import ClassVar

from pydantic import Field, model_validator

from config.config import WEAK_PASSWORDS, BaseServiceSettings, Environment, load_settings

_MIN_PRODUCTION_DB_PASSWORD_LENGTH = 12
_PLACEHOLDER_MARKERS = ("change_me", "changeme", "dev_password", "example", "placeholder", "not-a-secret")


class BaseServiceAppSettings(BaseServiceSettings):
    """BASE service settings with a dedicated least-privilege PostgreSQL role.

    The BASE service owns no tables and serves no data from PostgreSQL; it only needs to open a
    connection, see its own (empty) schema for health checks and track Alembic revisions. Schema and
    role creation happen in the migration process using the administrator connection, so the serving
    process runs as ``BASE_DB_ROLE`` (``svc_base``): no superuser, no CREATEDB, no CREATEROLE, no
    BYPASSRLS, and ``USAGE`` on schema ``base`` only.
    """

    _FIXED_SERVICE_NAME: ClassVar[str] = "base"
    _FIXED_POSTGRES_SCHEMA: ClassVar[str] = "base"

    SERVICE_NAME: str = "base"
    POSTGRES_SCHEMA: str = "base"

    # Dedicated migration connection (administrator); never used by the serving process.
    MIGRATION_DATABASE_URL: str | None = None
    BASE_DB_ROLE: str = Field(default="svc_base", min_length=1)
    # Password assigned to BASE_DB_ROLE by the migration. The serving process receives the same value
    # as POSTGRES_PASSWORD (it logs in as that role).
    BASE_DB_PASSWORD: str | None = None

    @model_validator(mode="after")
    def _validate_base_role(self) -> BaseServiceAppSettings:
        if self.APP_ENV != Environment.PRODUCTION:
            return self
        if self.PROCESS_ROLE == "serve":
            # Fail closed if the serving process is ever pointed back at another identity
            # (for example the administrator account).
            if self.POSTGRES_USER != self.BASE_DB_ROLE:
                raise ValueError(
                    f"BASE service must connect as its dedicated role '{self.BASE_DB_ROLE}' in production "
                    "(POSTGRES_USER does not match BASE_DB_ROLE)."
                )
            return self
        password = (self.BASE_DB_PASSWORD or "").strip()
        if not password:
            raise ValueError("BASE_DB_PASSWORD is required in production.")
        lowered = password.lower()
        if (
            lowered in WEAK_PASSWORDS
            or any(marker in lowered for marker in _PLACEHOLDER_MARKERS)
            or len(password) < _MIN_PRODUCTION_DB_PASSWORD_LENGTH
        ):
            raise ValueError("BASE_DB_PASSWORD is weak or a placeholder and is not permitted in production.")
        if password == self.POSTGRES_PASSWORD:
            raise ValueError("BASE_DB_PASSWORD must differ from the administrator password.")
        return self


@lru_cache(maxsize=4)
def get_base_settings() -> BaseServiceAppSettings:
    """Return validated settings scoped to the BASE service and schema."""
    return load_settings(BaseServiceAppSettings, SERVICE_NAME="base", POSTGRES_SCHEMA="base")


def clear_base_settings_cache() -> None:
    get_base_settings.cache_clear()
