"""Pydantic schemas for the BASE foundation service endpoints."""

from __future__ import annotations

from pydantic import BaseModel

from shared.schemas import ServiceInfo


class PingData(BaseModel):
    """Lightweight connectivity response payload."""

    status: str = "pong"
    service: str
    schema_name: str


__all__ = ["PingData", "ServiceInfo"]
