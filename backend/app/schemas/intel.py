"""Threat-intelligence lookup results.

Three outcomes are kept apart (design principle 5):
  found     - the service knows the indicator and returned a score
  not_found - the service answered and has no reports on it
  error     - the lookup failed: the reputation is UNKNOWN, not clean
"""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel


class IntelStatus(str, Enum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    ERROR = "error"


class IntelResult(BaseModel):
    intel_id: str  # e.g. T1; agents cite it like an event ID
    indicator: str
    status: IntelStatus
    source: str = "abuseipdb_stub"
    abuse_confidence_score: int | None = None  # 0-100
    total_reports: int | None = None
    country: str | None = None
    usage_type: str | None = None
    isp: str | None = None  # Day 16: real AbuseIPDB answers carry these too
    domain: str | None = None
    last_reported_at: str | None = None
    error: str | None = None
    retrieved_at: datetime
