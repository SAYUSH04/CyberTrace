"""Threat-intelligence lookups: IP reputation (AbuseIPDB) and, since Day 22, VirusTotal for
file hashes, IPs and domains.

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
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import UTC, datetime
from pathlib import Path

from ..config import settings
from ..origin import STORED_SOURCES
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


def providers() -> set[str]:
    """THREAT_INTEL_PROVIDER as a set, e.g. "abuseipdb,virustotal" -> {"abuseipdb", "virustotal"}."""
    return {p.strip().lower() for p in settings.threat_intel_provider.split(",") if p.strip()}


# ---------- Day 22: VirusTotal (file hashes, IPs, domains) ----------

VT_URL = "https://www.virustotal.com/api/v3"
VT_PATHS = {"sha256": "files", "ip": "ip_addresses", "domain": "domains"}
_vt_cache: dict[tuple[str, str], tuple[float, dict | None]] = {}  # None = VirusTotal has never seen it
_vt_calls: deque[float] = deque()
DOC_DOMAINS = (".example", ".test", ".invalid", ".localhost", ".local", ".internal", ".lan")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
SHA256_RE = re.compile(r"\b[0-9a-f]{64}\b")


def is_documentation_domain(value: str) -> bool:
    v = value.lower().rstrip(".")
    return v.endswith(DOC_DOMAINS) or v in ("example.com", "example.org", "example.net") or \
        v.endswith((".example.com", ".example.org", ".example.net"))


def _vt_rate_limit() -> None:
    now = time.time()
    while _vt_calls and now - _vt_calls[0] > 60:
        _vt_calls.popleft()
    if len(_vt_calls) >= settings.virustotal_requests_per_minute:
        raise LookupFailed(f"VirusTotal limit of {settings.virustotal_requests_per_minute} lookups a minute reached; "
                           "not looked up this time")
    _vt_calls.append(now)


def _virustotal(kind: str, value: str) -> dict | None:
    """Fields for IntelResult from VirusTotal, None if VirusTotal has no record, or LookupFailed."""
    key = (kind, value.lower())
    cached = _vt_cache.get(key)
    if cached and time.time() - cached[0] < settings.virustotal_cache_seconds:
        return cached[1]
    if not settings.virustotal_api_key:
        raise LookupFailed("VIRUSTOTAL_API_KEY is not set")
    _vt_rate_limit()
    url = f"{VT_URL}/{VT_PATHS[kind]}/{urllib.parse.quote(value.lower())}"
    try:
        body = _fetch(url, {"x-apikey": settings.virustotal_api_key, "Accept": "application/json"},
                      settings.virustotal_timeout_seconds)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:  # VirusTotal answered: it has never seen this indicator
            _vt_cache[key] = (time.time(), None)
            return None
        reason = {401: "API key rejected", 403: "API key not allowed to do this",
                  429: "quota reached (HTTP 429)"}.get(exc.code, f"HTTP {exc.code}")
        raise LookupFailed(f"VirusTotal: {reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LookupFailed(f"VirusTotal unreachable: {getattr(exc, 'reason', exc)}") from exc
    except ValueError as exc:
        raise LookupFailed("VirusTotal answered with something that is not JSON") from exc
    attrs = ((body or {}).get("data") or {}).get("attributes") if isinstance(body, dict) else None
    if not isinstance(attrs, dict) or "last_analysis_stats" not in attrs:
        raise LookupFailed(f"VirusTotal answer had no analysis: {str(body)[:200]}")
    stats = attrs["last_analysis_stats"]
    fields = {"vt_malicious": stats.get("malicious", 0), "vt_suspicious": stats.get("suspicious", 0),
              "vt_engines": sum(v for k, v in stats.items() if isinstance(v, int) and k != "type-unsupported"),
              "vt_reputation": attrs.get("reputation"),
              "threat_label": (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"),
              "file_type": attrs.get("type_description"), "file_name": attrs.get("meaningful_name"),
              "as_owner": attrs.get("as_owner"), "country": attrs.get("country")}
    fields = {k: v for k, v in fields.items() if v is not None}
    _vt_cache[key] = (time.time(), fields)
    return fields


def _vt_result(intel_id: str, kind: str, value: str, now: datetime) -> IntelResult:
    try:
        fields = _virustotal(kind, value)
    except LookupFailed as exc:
        return IntelResult(intel_id=intel_id, indicator=value, indicator_type=kind, status=IntelStatus.ERROR,
                           source="virustotal", error=str(exc), retrieved_at=now)
    if fields is None:
        return IntelResult(intel_id=intel_id, indicator=value, indicator_type=kind, status=IntelStatus.NOT_FOUND,
                           source="virustotal", retrieved_at=now)
    flagged = (fields.get("vt_malicious") or 0) + (fields.get("vt_suspicious") or 0)
    return IntelResult(intel_id=intel_id, indicator=value, indicator_type=kind, source="virustotal",
                       status=IntelStatus.FOUND if flagged else IntelStatus.NOT_FOUND, retrieved_at=now, **fields)


FEED_ORDER = {"ip": ["virustotal", "otx", "abusech"],
              "sha256": ["virustotal", "otx", "abusech"],
              "domain": ["virustotal", "otx", "abusech"]}
FEED_SOURCE = {"otx": "alienvault_otx"}


def _feed_result(provider: str, intel_id: str, kind: str, value: str, now: datetime) -> IntelResult:
    """One result from VirusTotal, OTX or abuse.ch (hashes: MalwareBazaar; IPs/domains: ThreatFox)."""
    if provider == "virustotal":
        return _vt_result(intel_id, kind, value, now)
    from . import feeds

    source = FEED_SOURCE.get(provider) or ("malwarebazaar" if kind == "sha256" else "threatfox")
    lookup = {"otx": feeds.otx, "malwarebazaar": feeds.malwarebazaar, "threatfox": feeds.threatfox}[
        provider if provider == "otx" else source]
    try:
        fields = lookup(kind, value)
    except feeds.LookupFailed as exc:
        return IntelResult(intel_id=intel_id, indicator=value, indicator_type=kind, status=IntelStatus.ERROR,
                           source=source, error=str(exc), retrieved_at=now)
    if not fields or (provider == "otx" and not fields.get("otx_pulses")):
        return IntelResult(intel_id=intel_id, indicator=value, indicator_type=kind, status=IntelStatus.NOT_FOUND,
                           source=source, retrieved_at=now, **(fields or {}))
    return IntelResult(intel_id=intel_id, indicator=value, indicator_type=kind, status=IntelStatus.FOUND,
                       source=source, retrieved_at=now, **{k: v for k, v in fields.items() if v is not None})


def lookup_ips(ips: list[str], scenario: str, base: Path | None = None) -> list[IntelResult]:
    """Look up each distinct external IP once. Internal IPs are skipped."""
    return lookup_indicators(ips, [], [], scenario, base)


def lookup_indicators(ips: list[str], hashes: list[str], domains: list[str], scenario: str,
                      base: Path | None = None) -> list[IntelResult]:
    """Day 22: IPs (AbuseIPDB, then VirusTotal), file hashes and domains (VirusTotal).

    Real services are only asked about real indicators: documentation IPs and domains, and anything
    in stub mode, are answered from the scenario's threat_intel.json ("ips", "hashes", "domains").
    IDs are T1, T2, ... in that order, so the IP results keep the IDs they had before Day 22.
    """
    path = (base or settings.scenarios_dir) / scenario / "threat_intel.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    use = providers()
    results: list[IntelResult] = []

    def next_id() -> str:
        return f"T{len(results) + 1}"

    def stub(value: str, kind: str, table: str) -> IntelResult | None:
        now = datetime.now(UTC)
        if value in data.get("force_error", {}):
            return IntelResult(intel_id=next_id(), indicator=value, indicator_type=kind, status=IntelStatus.ERROR,
                               error=data["force_error"][value], retrieved_at=now)
        if value in data.get(table, {}):
            return IntelResult(intel_id=next_id(), indicator=value, indicator_type=kind, status=IntelStatus.FOUND,
                               retrieved_at=now, **data[table][value])
        return None

    real_ips = []
    for ip in dict.fromkeys(ip for ip in ips if is_external_ip(ip)):
        now = datetime.now(UTC)
        if "abuseipdb" in use and not is_documentation_ip(ip):
            try:
                fields = _abuseipdb(ip)
            except LookupFailed as exc:
                results.append(IntelResult(intel_id=next_id(), indicator=ip, status=IntelStatus.ERROR,
                                           source="abuseipdb", error=str(exc), retrieved_at=now))
            else:
                status = IntelStatus.FOUND if (fields.get("total_reports") or 0) > 0 else IntelStatus.NOT_FOUND
                results.append(IntelResult(intel_id=next_id(), indicator=ip, status=status, source="abuseipdb",
                                           retrieved_at=now, **fields))
        elif (found := stub(ip, "ip", "ips")) is not None:
            results.append(found)
        elif is_documentation_ip(ip) or scenario not in STORED_SOURCES:
            results.append(IntelResult(intel_id=next_id(), indicator=ip, status=IntelStatus.NOT_FOUND, retrieved_at=now))
        elif not use & set(FEED_ORDER["ip"]):
            # Day 28: nobody was asked about this real address, which is not the same as "no record of it"
            results.append(IntelResult(intel_id=next_id(), indicator=ip, status=IntelStatus.ERROR, retrieved_at=now,
                                       source="none", error="no real threat-intel service is set up "
                                                            "(THREAT_INTEL_PROVIDER in .env)"))
        if not is_documentation_ip(ip):
            real_ips.append(ip)

    # Day 22-23: VirusTotal, AlienVault OTX and abuse.ch for real IPs, file hashes and domains
    clean_hashes = list(dict.fromkeys(h.lower() for h in hashes if SHA256_RE.fullmatch(h.lower())))
    clean_domains = list(dict.fromkeys(d.lower().rstrip(".") for d in domains if DOMAIN_RE.match(d.lower().rstrip("."))))
    for kind, values in (("ip", real_ips), ("sha256", clean_hashes), ("domain", clean_domains)):
        for value in values:
            if kind != "ip":
                found = stub(value, kind, "hashes" if kind == "sha256" else "domains")
                if found:
                    results.append(found)
                    continue
                if kind == "domain" and is_documentation_domain(value):
                    continue
            for provider in FEED_ORDER[kind]:
                if provider in use:
                    results.append(_feed_result(provider, next_id(), kind, value, datetime.now(UTC)))
    return results


__all__ = ["IntelResult", "IntelStatus", "is_external_ip", "lookup_indicators", "lookup_ips"]
