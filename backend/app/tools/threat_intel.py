"""IP reputation lookup: a stub shaped like AbuseIPDB for the MVP.

Answers come from the scenario's threat_intel.json, so demos are repeatable
and no real data leaves the machine. The real AbuseIPDB client replaces
this in Phase 4 behind the same function.

See schemas/intel.py for the three outcomes (found / not_found / error).
"""

import ipaddress
import json
from datetime import UTC, datetime
from pathlib import Path

from ..config import settings
from ..schemas.intel import IntelResult, IntelStatus


def is_external_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global or str(ip).startswith(("203.0.113.", "198.51.100.", "192.0.2."))  # doc ranges = "internet"


def lookup_ips(ips: list[str], scenario: str, base: Path | None = None) -> list[IntelResult]:
    """Look up each distinct external IP once. Internal IPs are skipped."""
    path = (base or settings.scenarios_dir) / scenario / "threat_intel.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"ips": {}, "force_error": {}}
    results = []
    for ip in dict.fromkeys(ip for ip in ips if is_external_ip(ip)):
        now = datetime.now(UTC)
        intel_id = f"T{len(results) + 1}"
        if ip in data.get("force_error", {}):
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
