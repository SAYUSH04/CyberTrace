"""Day 23: community threat feeds next to AbuseIPDB and VirusTotal.

- AlienVault OTX: how many community "pulses" (reports) mention an IP, domain or file hash,
  with their titles, malware families and tags.
- abuse.ch ThreatFox: known indicators of compromise (IPs, domains, hashes) with malware family
  and confidence.
- abuse.ch MalwareBazaar: known malware samples by file hash.

Each lookup returns the fields for an IntelResult, None when the feed answered "no record",
or raises LookupFailed (the case then says "unknown", never "clean").
"""

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from ..config import settings

OTX_URL = "https://otx.alienvault.com/api/v1/indicators"
OTX_TYPES = {"ip": "IPv4", "domain": "domain", "sha256": "file"}
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
_cache: dict[tuple[str, str, str], tuple[float, dict | None]] = {}


class LookupFailed(Exception):
    pass


def _get(url: str, headers: dict[str, str], timeout: float) -> dict:
    """GET a JSON document. Tests replace this."""
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (fixed https URL)
        return json.loads(response.read().decode("utf-8"))


def _post(url: str, body: bytes, headers: dict[str, str], timeout: float) -> dict:
    """POST and read a JSON answer. Tests replace this."""
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (fixed https URL)
        return json.loads(response.read().decode("utf-8"))


def _call(name: str, fn, *args):
    try:
        return fn(*args)
    except urllib.error.HTTPError as exc:
        reason = {401: "API key rejected", 403: "API key rejected or not allowed",
                  429: "rate limit reached (HTTP 429)"}.get(exc.code, f"HTTP {exc.code}")
        raise LookupFailed(f"{name}: {reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LookupFailed(f"{name} unreachable: {getattr(exc, 'reason', exc)}") from exc
    except ValueError as exc:
        raise LookupFailed(f"{name} answered with something that is not JSON") from exc


def _cached(provider: str, kind: str, value: str, lookup) -> dict | None:
    key = (provider, kind, value.lower())
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < settings.feeds_cache_seconds:
        return hit[1]
    fields = lookup()
    _cache[key] = (time.time(), fields)
    return fields


def otx(kind: str, value: str) -> dict | None:
    if not settings.otx_api_key:
        raise LookupFailed("OTX_API_KEY is not set")

    def lookup():
        url = f"{OTX_URL}/{OTX_TYPES[kind]}/{urllib.parse.quote(value)}/general"
        try:
            body = _call("AlienVault OTX", _get, url, {"X-OTX-API-KEY": settings.otx_api_key},
                         settings.feeds_timeout_seconds)
        except LookupFailed as exc:
            if "HTTP 404" in str(exc):
                return None
            raise
        info = body.get("pulse_info") if isinstance(body, dict) else None
        if not isinstance(info, dict):
            raise LookupFailed(f"AlienVault OTX answer had no pulse_info: {str(body)[:200]}")
        pulses = info.get("pulses") or []
        families = [f.get("display_name") for p in pulses for f in (p.get("malware_families") or [])
                    if isinstance(f, dict) and f.get("display_name")]
        tags = sorted({t for p in pulses for t in (p.get("tags") or []) if isinstance(t, str)})[:10]
        return {"otx_pulses": int(info.get("count") or 0), "report_names": [p.get("name", "") for p in pulses[:3]],
                "malware_family": families[0] if families else None, "tags": tags,
                "country": body.get("country_name"), "as_owner": body.get("asn")}
    return _cached("otx", kind, value, lookup)


def threatfox(kind: str, value: str) -> dict | None:
    if not settings.abusech_api_key:
        raise LookupFailed("ABUSECH_API_KEY is not set")

    def lookup():
        query = {"query": "search_hash", "hash": value} if kind == "sha256" else {"query": "search_ioc",
                                                                                   "search_term": value}
        body = _call("ThreatFox", _post, THREATFOX_URL, json.dumps(query).encode(),
                     {"Auth-Key": settings.abusech_api_key, "Content-Type": "application/json"},
                     settings.feeds_timeout_seconds)
        status = body.get("query_status") if isinstance(body, dict) else None
        if status in ("no_result", "no_results", "illegal_search_term"):
            return None
        if status != "ok" or not isinstance(body.get("data"), list) or not body["data"]:
            raise LookupFailed(f"ThreatFox: {status or str(body)[:200]}")
        ioc = body["data"][0]
        return {"malware_family": ioc.get("malware_printable"), "tags": [t for t in (ioc.get("tags") or [])][:10],
                "ioc_confidence": ioc.get("confidence_level"), "first_seen": ioc.get("first_seen"),
                "report_names": [ioc.get("threat_type_desc") or ioc.get("threat_type") or ""]}
    return _cached("threatfox", kind, value, lookup)


def malwarebazaar(kind: str, value: str) -> dict | None:
    if kind != "sha256":
        return None
    if not settings.abusech_api_key:
        raise LookupFailed("ABUSECH_API_KEY is not set")

    def lookup():
        body = _call("MalwareBazaar", _post, MALWAREBAZAAR_URL,
                     urllib.parse.urlencode({"query": "get_info", "hash": value}).encode(),
                     {"Auth-Key": settings.abusech_api_key, "Content-Type": "application/x-www-form-urlencoded"},
                     settings.feeds_timeout_seconds)
        status = body.get("query_status") if isinstance(body, dict) else None
        if status in ("hash_not_found", "no_results"):
            return None
        if status != "ok" or not isinstance(body.get("data"), list) or not body["data"]:
            raise LookupFailed(f"MalwareBazaar: {status or str(body)[:200]}")
        s = body["data"][0]
        return {"malware_family": s.get("signature"), "file_type": s.get("file_type"),
                "file_name": s.get("file_name"), "tags": (s.get("tags") or [])[:10], "first_seen": s.get("first_seen")}
    return _cached("malwarebazaar", kind, value, lookup)
