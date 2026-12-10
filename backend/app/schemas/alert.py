"""The alert a SIEM or a person submits to start an investigation."""

from datetime import datetime
from typing import Any

from pydantic import Field, field_validator

from .common import Severity, StrictModel, require_timezone


class AlertIn(StrictModel):
    """Body of POST /api/alerts."""

    alert_id: str = Field(min_length=1, description="ID given by the alert source")
    source: str = Field(min_length=1, description="Where the alert came from, e.g. 'simulated_siem'")
    rule_name: str = Field(min_length=1, description="Detection rule that fired")
    description: str = Field(min_length=1)
    timestamp: datetime = Field(description="When the alert fired (timezone required)")
    severity: Severity = Severity.UNKNOWN
    user: str | None = None
    host: str | None = None
    source_ip: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict, description="Original alert, kept unchanged")

    _tz = field_validator("timestamp")(require_timezone)
