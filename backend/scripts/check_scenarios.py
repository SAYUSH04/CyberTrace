"""Check every scenario folder against the schemas.

Run from the backend folder:  python scripts/check_scenarios.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.scenarios import list_scenarios, load_scenario  # noqa: E402


def main() -> int:
    ok = True
    for name in list_scenarios():
        try:
            s = load_scenario(name)
            ids = [e.event_id for e in s.logs + s.post_action_logs]
            dupes = {i for i in ids if ids.count(i) > 1}
            if dupes:
                raise ValueError(f"duplicate event IDs: {sorted(dupes)}")
            print(f"OK    {name}: {len(s.logs)} events, {len(s.post_action_logs)} post-action events")
        except Exception as exc:  # show every broken scenario, not just the first
            ok = False
            print(f"ERROR {name}: {exc}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
