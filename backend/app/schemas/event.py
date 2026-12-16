"""A log event in CyberTrace's common format.

Design rules (from the project knowledge document, section 12):
- keep the original record in `raw`
- never invent missing values: use None
- keep original severity separately
- keep source time (`timestamp`) and `ingestion_time` distinct
"""

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import Field, field_validator

from .common import StrictModel, require_timezone

SCHEMA_VERSION = "1.0"


class Outcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class NormalisedEvent(StrictModel):
    event_id: str = Field(pattern=r"^E\d+$", description="Unique ID, e.g. E101")
    timestamp: datetime
    source: str = Field(min_length=1, description="e.g. authentication_log, endpoint_log, firewall_log")
    event_type: str = Field(min_length=1, description="e.g. failed_login, successful_login, process_start")
    outcome: Outcome = Outcome.UNKNOWN
    principal: str | None = Field(default=None, description="User account involved")
    asset_id: str | None = Field(default=None, description="Host involved")
    source_ip: str | None = None
    destination: str | None = None
    process: str | None = None
    file_path: str | None = Field(default=None, description="File involved (Day 15), e.g. /tmp/.x/miner")
    message: str | None = None
    severity_original: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)
    ingestion_time: datetime | None = None
    schema_version: str = SCHEMA_VERSION

    _tz = field_validator("timestamp")(require_timezone)

    @field_validator("ingestion_time")
    @classmethod
    def _ingestion_tz(cls, value: datetime | None) -> datetime | None:
        return None if value is None else require_timezone(value)
