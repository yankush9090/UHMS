"""Reusable abstract ORM mixins for the BASE service.

No business tables are defined here; domain tables belong in their own service branches.
"""

from __future__ import annotations

from common.models import TimestampMixin, UUIDPrimaryKeyMixin
from services.base.database import Base

__all__ = ["Base", "TimestampMixin", "UUIDPrimaryKeyMixin"]
