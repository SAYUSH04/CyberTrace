"""Day 7: get the database ready for a demo.

From the backend folder, with the server STOPPED:
    python scripts/demo_setup.py            # add one waiting case per scenario
    python scripts/demo_setup.py --reset    # delete all old cases first

Each scenario's alert is submitted and investigated (using LLM_PROVIDER from .env),
so the dashboard opens with cases waiting for review. Then start the server and
the dashboard as usual.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.scenarios import list_scenarios  # noqa: E402

settings.data_mode = "demo"  # this script is about the practice scenarios


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reset", action="store_true", help="delete the database first")
    parser.add_argument("scenarios", nargs="*", help="default: all")
    args = parser.parse_args()

    if not settings.database_url.startswith("sqlite:///"):
        print("This helper only handles the SQLite database.")
        return 1
    db_file = Path(settings.database_url.removeprefix("sqlite:///"))
    if args.reset and db_file.exists():
        try:
            db_file.unlink()
        except PermissionError:
            print(f"Cannot delete {db_file}: stop the uvicorn server first, then run this again.")
            return 1
        print(f"Deleted {db_file}")

    print(f"LLM provider: {settings.llm_provider}")
    ok = True
    with TestClient(create_app()) as client:
        for name in args.scenarios or list_scenarios():
            r = client.post(f"/api/scenarios/{name}/submit")
            case = r.json()
            if r.status_code != 201:
                ok = False
                print(f"ERROR {name}: HTTP {r.status_code} {case}")
                continue
            note = case.get("error") or ""
            print(f"{case['status']:<13} {case['case_id']}  {name}  {note}")
            ok &= case["status"] == "NEEDS_REVIEW"
    print("\nReady: start the server and open the dashboard." if ok else "\nSome cases did not reach NEEDS_REVIEW (see above).")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
