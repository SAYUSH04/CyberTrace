"""IP reputation lookup.

Two sources behind one function (lookup_ips):
- the stub: answers from the scenario's threat_intel.json, so demos are repeatable
  and nothing leaves the machine (THREAT_INTEL_PROVIDER=stub, the default)
- AbuseIPDB (Day 16): the real API for public IPs (THREAT_INTEL_PROVIDER=abuseipdb
  plus ABUSEIPDB_API_KEY). Documentation-range IPs (scenarios, Docker lab) are not
  real addresses, so they always use the stub.

See schemas/intel.py for the three outcomes (found / not_found / error). A lookup
that fails is an ERROR (unknown reputation), never "not found".
"""

import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from ..config import settings
from ..schemas.intel import IntelResult, IntelStatus

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
DOC_PREFIXES = ("203.0.113.", "198.51.100.", "192.0.2.")
_cache: dict[str, tuple[float, dict]] = {}  # ip -> (time, fields) for real answers only


def is_documentation_ip(value: str) -> bool:
    return value.startswith(DOC_PREFIXES)


def is_external_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global or is_documentation_ip(str(ip))  # doc ranges = "internet"


class LookupFailed(Exception):
    pass


def _fetch(url: str, headers: dict[str, str], timeout: float) -> dict:
    """GET a JSON document. Tests replace this."""
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (fixed https URL)
        return json.loads(response.read().decode("utf-8"))


def _abuseipdb(ip: str) -> dict:
    """Fields for IntelResult from AbuseIPDB, or LookupFailed."""
    cached = _cache.get(ip)
    if cached and time.time() - cached[0] < settings.abuseipdb_cache_seconds:
        return cached[1]
    if not settings.abuseipdb_api_key:
        raise LookupFailed("ABUSEIPDB_API_KEY is not set")
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": settings.abuseipdb_max_age_days})
    try:
        body = _fetch(f"{ABUSEIPDB_URL}?{query}", {"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
                      settings.abuseipdb_timeout_seconds)
    except urllib.error.HTTPError as exc:
        reason = {401: "API key rejected", 429: "daily limit reached (HTTP 429)"}.get(exc.code, f"HTTP {exc.code}")
        raise LookupFailed(f"AbuseIPDB: {reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LookupFailed(f"AbuseIPDB unreachable: {getattr(exc, 'reason', exc)}") from exc
    except ValueError as exc:
        raise LookupFailed("AbuseIPDB answered with something that is not JSON") from exc
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict) or "abuseConfidenceScore" not in data:
        raise LookupFailed(f"AbuseIPDB answer had no data: {str(body)[:200]}")
    fields = {"abuse_confidence_score": data.get("abuseConfidenceScore"), "total_reports": data.get("totalReports"),
              "country": data.get("countryCode"), "usage_type": data.get("usageType"), "isp": data.get("isp"),
              "domain": data.get("domain"), "last_reported_at": data.get("lastReportedAt")}
    _cache[ip] = (time.time(), fields)
    return fields


def lookup_ips(ips: list[str], scenario: str, base: Path | None = None) -> list[IntelResult]:
    """Look up each distinct external IP once. Internal IPs are skipped."""
    path = (base or settings.scenarios_dir) / scenario / "threat_intel.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"ips": {}, "force_error": {}}
    real = settings.threat_intel_provider == "abuseipdb"
    results = []
    for ip in dict.fromkeys(ip for ip in ips if is_external_ip(ip)):
        now = datetime.now(UTC)
        intel_id = f"T{len(results) + 1}"
        if real and not is_documentation_ip(ip):
            try:
                fields = _abuseipdb(ip)
            except LookupFailed as exc:
                results.append(IntelResult(intel_id=intel_id, indicator=ip, status=IntelStatus.ERROR, source="abuseipdb",
                                           error=str(exc), retrieved_at=now))
                continue
            status = IntelStatus.FOUND if (fields.get("total_reports") or 0) > 0 else IntelStatus.NOT_FOUND
            results.append(IntelResult(intel_id=intel_id, indicator=ip, status=status, source="abuseipdb",
                                       retrieved_at=now, **fields))
        elif ip in data.get("force_error", {}):
            results.append(IntelResult(intel_id=intel_id, indicator=ip, status=IntelStatus.ERROR,
                                       error=data["force_error"][ip], retrieved_at=now))
        elif ip in data.get("ips", {}):
            results.append(IntelResult(intel_id=intel_id, indicator=ip, status=IntelStatus.FOUND,
                                       retrieved_at=now, **data["ips"][ip]))
        else:
            results.append(IntelResult(intel_id=intel_id, indicator=ip, status=IntelStatus.NOT_FOUND,
                                       retrieved_at=now))
    return results

__all__ = ["IntelResult", "IntelStatus", "is_external_ip", "lookup_ips"]
