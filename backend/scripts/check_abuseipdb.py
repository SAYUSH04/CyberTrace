"""Day 16: check that the real AbuseIPDB lookup works with your key.

From the backend folder (venv active), with ABUSEIPDB_API_KEY in .env:

    python scripts/check_abuseipdb.py                 # looks up 8.8.8.8 (Google DNS: few or no reports)
    python scripts/check_abuseipdb.py 1.2.3.4 5.6.7.8

Uses one check per IP from your daily quota (1000 a day on the free plan).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import settings  # noqa: E402
from app.tools.threat_intel import lookup_ips  # noqa: E402


def main() -> int:
    ips = sys.argv[1:] or ["8.8.8.8"]
    settings.threat_intel_provider = "abuseipdb"
    if not settings.abuseipdb_api_key:
        print("ABUSEIPDB_API_KEY is not set in .env. Get a free key at https://www.abuseipdb.com/register")
        return 1
    ok = True
    for r in lookup_ips(ips, "none"):
        if r.status.value == "error":
            ok = False
            print(f"{r.indicator}: LOOKUP FAILED: {r.error}")
        else:
            print(f"{r.indicator}: {r.status.value}, score {r.abuse_confidence_score}/100, {r.total_reports} reports, "
                  f"{r.country}, {r.usage_type}, {r.isp} (source: {r.source})")
    print("\nAbuseIPDB works. Set THREAT_INTEL_PROVIDER=abuseipdb in .env to use it in cases." if ok else "")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
