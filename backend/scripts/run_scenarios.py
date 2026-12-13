"""Day 6: run every scenario end to end and print what passed.

From the backend folder:
    python scripts/run_scenarios.py            # canned agent answers (no key needed)
    python scripts/run_scenarios.py --live     # real LLM from .env (LLM_PROVIDER=gemini)

Uses a temporary database, so your cybertrace.db is not touched.
"""

import argparse
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.llm import FakeLLM  # noqa: E402
from app.main import create_app  # noqa: E402
from app.orchestrator.llm_provider import default_llm_for_case  # noqa: E402
from app.scenario_runner import run_scenario  # noqa: E402
from app.scenarios import list_scenarios  # noqa: E402


def canned(case):
    text = (settings.scenarios_dir / case.log_source / "fake_agent_output.json").read_text(encoding="utf-8")
    return FakeLLM(lambda system, prompt: text)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("scenarios", nargs="*", help="default: all")
    parser.add_argument("--live", action="store_true", help="use the LLM from .env instead of canned answers")
    args = parser.parse_args()

    all_ok = True
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(f"sqlite:///{Path(tmp) / 'run.db'}", default_llm_for_case if args.live else canned)
        with TestClient(app) as client:
            for name in args.scenarios or list_scenarios():
                report = run_scenario(client, name)
                all_ok &= report.passed
                print(f"\n{'PASS' if report.passed else 'FAIL'}  {name}  ->  {report.final_status}  ({report.case_id})")
                for c in report.checks:
                    print(f"   {'ok ' if c.passed else 'XX '} {c.name}{': ' + c.detail if c.detail and not c.passed else ''}")
    print("\nAll scenarios passed." if all_ok else "\nSome checks failed (marked XX).")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
