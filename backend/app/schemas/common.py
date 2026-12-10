"""Shared building blocks used by several schemas."""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    """Base model: unknown fields are rejected so typos are caught early."""

    model_config = ConfigDict(extra="forbid")


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"  # missing information is unknown, not "low"


class Entities(StrictModel):
    """Things an alert or finding can involve. Empty list = none known."""

    users: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)


def require_timezone(value: datetime) -> datetime:
    """Reject timestamps without a timezone, e.g. '2026-12-01T02:10:00'.

    Comparing naive and timezone-aware times silently breaks timelines,
    so every timestamp must say its offset (use 'Z' for UTC).
    """
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone, e.g. 2026-12-01T02:10:00Z")
    return value
