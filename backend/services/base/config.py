"""Configuration loader for the BASE service."""

from __future__ import annotations

from config.config import BaseServiceSettings, get_settings


def get_base_settings() -> BaseServiceSettings:
    """Return validated settings scoped to the BASE service and schema."""
    return get_settings(service_name="base", postgres_schema="base")
