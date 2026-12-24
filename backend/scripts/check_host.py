"""Day 28: can CyberTrace read this computer's own security logs? Read-only; nothing is saved or sent anywhere.

    python backend/scripts/check_host.py             # from the repo folder, venv active

Shows what was read in the last 24 hours, which logs could not be read and how to fix it, and which cases
CyberTrace would open. --expect is for the automatic test on GitHub.
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import settings  # noqa: E402
from app.host import collect  # noqa: E402
from app.host.detect import detect  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--expect", default="", help="comma list of event types that must be found")
    args = parser.parse_args()
    if settings.host_monitor == "off":
        settings.host_monitor = "auto"
        print("HOST_MONITOR is off in .env; checking anyway. Set HOST_MONITOR=auto to use it.\n")
    print(f"Reading: {', '.join(collect.systems()) or 'nothing (no Windows or Linux log found)'}")
    pairs = collect.read_new()
    events = [e.model_copy(update={"event_id": f"E{n}"}) for n, (_, e) in enumerate(pairs, 1)]
    for (source, kind), n in sorted(Counter((e.source, e.event_type) for e in events).items()):
        print(f"  {n:>5}  {kind}  ({source})")
    if not events:
        print("  no security events in the last 24 hours")
    for log, why in collect.unavailable().items():
        print(f"COULD NOT READ {log}: {why}")
    alerts = detect(events)
    print(f"\nCyberTrace would open {len(alerts)} case(s):")
    for a in alerts:
        print(f"  {a.severity.value:<8} {a.rule_name}: {a.description}")
    missing = {k.strip() for k in args.expect.split(",") if k.strip()} - {e.event_type for e in events}
    if missing:
        print(f"\nExpected but not found: {', '.join(sorted(missing))}")
    return 1 if missing or (args.expect and collect.unavailable()) else 0


if __name__ == "__main__":
    sys.exit(main())
