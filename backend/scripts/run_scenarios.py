"""Day 6: run every scenario end to end and print what passed.

From the backend folder:
    python scripts/run_scenarios.py            # canned agent answers (no key needed)
    python scripts/run_scenarios.py --live     # real LLM from .env (LLM_PROVIDER=gemini)

Uses a temporary database, so your cybertrace.db is not touched.
"""

import argparse
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.orchestrator.llm_provider import default_llm_for_case, offline_llm  # noqa: E402
from app.scenario_runner import run_scenario  # noqa: E402
from app.scenarios import list_scenarios  # noqa: E402

settings.data_mode = "demo"  # this script is about the practice scenarios


def canned(case):
    text = (settings.scenarios_dir / case.log_source / "fake_agent_output.json").read_text(encoding="utf-8")
    return offline_llm(lambda prompt: text)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("scenarios", nargs="*", help="default: all")
    parser.add_argument("--live", action="store_true", help="use the LLM from .env instead of canned answers")
    parser.add_argument("--pause", type=float, default=None,
                        help="seconds to wait between scenarios (default: 10 with --live, to stay under the "
                             "free-tier requests-per-minute limit; 0 otherwise)")
    args = parser.parse_args()
    pause = args.pause if args.pause is not None else (10.0 if args.live else 0.0)
    if args.live and settings.llm_provider != "gemini":
        print(f"Note: --live uses LLM_PROVIDER from .env, which is {settings.llm_provider!r}. "
              "Set LLM_PROVIDER=gemini to test the real model.")

    all_ok = True
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(f"sqlite:///{Path(tmp) / 'run.db'}", default_llm_for_case if args.live else canned)
        with TestClient(app) as client:
            for i, name in enumerate(args.scenarios or list_scenarios()):
                if i and pause:
                    time.sleep(pause)
                report = run_scenario(client, name)
                all_ok &= report.passed
                model = f", model {report.model}" if report.model else ""
                print(f"\n{'PASS' if report.passed else 'FAIL'}  {name}  ->  {report.final_status}  ({report.case_id}{model})")
                for c in report.checks:
                    print(f"   {'ok ' if c.passed else 'XX '} {c.name}{': ' + c.detail if c.detail and not c.passed else ''}")
    print("\nAll scenarios passed." if all_ok else "\nSome checks failed (marked XX).")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
