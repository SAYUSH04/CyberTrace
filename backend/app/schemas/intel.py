"""Threat-intelligence lookup results.

Three outcomes are kept apart (design principle 5):
  found     - the service knows the indicator and returned a score
  not_found - the service answered and has no reports on it
  error     - the lookup failed: the reputation is UNKNOWN, not clean
"""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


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
    # Day 22: what kind of indicator, and VirusTotal's answer (engines that flagged it, etc.)
    indicator_type: str = "ip"  # ip, sha256, domain
    vt_malicious: int | None = None  # engines that call it malicious
    vt_suspicious: int | None = None
    vt_engines: int | None = None  # engines that gave an answer
    vt_reputation: int | None = None  # VirusTotal community score (negative = bad)
    threat_label: str | None = None  # e.g. "trojan.xmrig/miner"
    file_type: str | None = None
    file_name: str | None = None
    as_owner: str | None = None
    # Day 23: AlienVault OTX and abuse.ch (ThreatFox, MalwareBazaar)
    otx_pulses: int | None = None  # how many OTX community reports ("pulses") mention it
    report_names: list[str] = Field(default_factory=list)  # a few pulse / report titles
    malware_family: str | None = None  # e.g. "Cobalt Strike", "AgentTesla"
    tags: list[str] = Field(default_factory=list)
    ioc_confidence: int | None = None  # ThreatFox confidence 0-100
    first_seen: str | None = None
    error: str | None = None
    retrieved_at: datetime
