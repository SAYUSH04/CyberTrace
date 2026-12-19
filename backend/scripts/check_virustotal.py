"""Day 22: check that the real VirusTotal lookup works with your key.

From the backend folder (venv active), with VIRUSTOTAL_API_KEY in .env:

    python scripts/check_virustotal.py                       # the harmless EICAR test file's hash
    python scripts/check_virustotal.py <sha256> 8.8.8.8 example-domain.com

Each indicator uses one lookup (free plan: 4 a minute, 500 a day).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import settings  # noqa: E402
from app.tools.threat_intel import SHA256_RE, is_external_ip, lookup_indicators  # noqa: E402

EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # antivirus test file, not malware


def main() -> int:
    args = sys.argv[1:] or [EICAR]
    if not settings.virustotal_api_key:
        print("VIRUSTOTAL_API_KEY is not set in .env. Get a free key at https://www.virustotal.com/gui/join-us "
              "(then your profile -> API key)")
        return 1
    settings.threat_intel_provider = "virustotal"
    ips = [a for a in args if is_external_ip(a)]
    hashes = [a for a in args if SHA256_RE.fullmatch(a.lower())]
    domains = [a for a in args if a not in ips and a not in hashes]
    ok = True
    for r in lookup_indicators(ips, hashes, domains, "none"):
        if r.status.value == "error":
            ok = False
            print(f"{r.indicator}: LOOKUP FAILED: {r.error}")
        elif r.vt_engines is None:
            print(f"{r.indicator}: VirusTotal has no record of it")
        else:
            print(f"{r.indicator} ({r.indicator_type}): {r.vt_malicious} of {r.vt_engines} engines say malicious, "
                  f"{r.vt_suspicious} suspicious; label {r.threat_label}; {r.file_type or r.as_owner or ''}")
    print("\nVirusTotal works. Add it to THREAT_INTEL_PROVIDER in .env, e.g. THREAT_INTEL_PROVIDER=abuseipdb,virustotal"
          if ok else "")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
