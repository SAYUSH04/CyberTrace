"""Day 23: one command that says whether CyberTrace is ready for real-time, real-data mode.

From the backend folder (venv active), after putting your keys in .env:

    python scripts/check_live.py            # checks keys, threat-intel services, ATT&CK data, lab, Wazuh
    python scripts/check_live.py --gemini   # also makes one real Gemini call

Every line says OK, MISSING (no key / not started) or FAILED (key or service problem), and what to do.
Each service is asked about one harmless indicator, so this uses at most one lookup of each free quota.
The dashboard's Health page shows the same checks (Day 26).
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.health import run_checks  # noqa: E402

results: list[tuple[str, str, str]] = []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gemini", action="store_true", help="also make one real Gemini call")
    args = parser.parse_args()
    results.clear()
    print("CyberTrace live readiness\n")
    for r in run_checks(probe=True, gemini_call=args.gemini):
        results.append((r["name"], r["state"], r["detail"]))
        print(f"{r['state']:<8} {r['name']:<22} {r['detail']}")
    failed = [n for n, s, _ in results if s == "FAILED"]
    missing = [n for n, s, _ in results if s == "MISSING"]
    print(f"\n{len(results) - len(failed) - len(missing)} OK, {len(missing)} missing, {len(failed)} failed.")
    if failed:
        print("Fix the FAILED lines first: a failed service means the dashboard shows 'lookup failed' for it.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
