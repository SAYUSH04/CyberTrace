"""Day 3: run the single agent on a scenario from the command line.

From the backend folder:
    python scripts/run_agent.py                      # scenario A, provider from .env
    python scripts/run_agent.py --fake               # canned answer, no API key needed
    python scripts/run_agent.py a_suspicious_login --show-prompt
    python scripts/run_agent.py --agents five         # Phase 3: the five agents, step by step (5 to 8 Gemini calls)
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.agents.five import run_five  # noqa: E402
from app.agents.single import AgentError, AgentInput, build_prompt, run_agent  # noqa: E402
from app.config import settings  # noqa: E402
from app.evidence import check_evidence  # noqa: E402
from app.llm import LLMError, get_llm  # noqa: E402
from app.orchestrator.llm_provider import offline_llm  # noqa: E402
from app.scenarios import load_scenario  # noqa: E402
from app.tools.log_search import SearchQuery, search_scenario_logs  # noqa: E402
from app.tools.threat_intel import lookup_ips  # noqa: E402


def gather(scenario: str) -> AgentInput:
    alert = load_scenario(scenario).alert
    logs = search_scenario_logs(scenario, SearchQuery.for_alert(alert))
    ips = [alert.source_ip or ""] + [e.source_ip or "" for e in logs.events]
    ips += [e.destination.rsplit(":", 1)[0] for e in logs.events if e.destination]
    return AgentInput(alert=alert, events=logs.events, threat_intel=lookup_ips(ips, scenario))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("scenario", nargs="?", default=settings.default_scenario)
    parser.add_argument("--fake", action="store_true", help="use the scenario's fake_agent_output.json")
    parser.add_argument("--agents", choices=["single", "five"], default=settings.agent_mode)
    parser.add_argument("--show-prompt", action="store_true")
    args = parser.parse_args()

    settings.agent_mode = args.agents
    data = gather(args.scenario)
    print(f"Scenario {args.scenario}: {len(data.events)} events, "
          f"{len(data.threat_intel)} threat-intel results "
          f"({', '.join(f'{t.intel_id}={t.indicator}:{t.status.value}' for t in data.threat_intel)})")
    if args.show_prompt:
        print(build_prompt(data))

    try:
        if args.fake or settings.llm_provider == "fake":
            canned = settings.scenarios_dir / args.scenario / "fake_agent_output.json"
            text = canned.read_text(encoding="utf-8")
            llm = offline_llm(lambda prompt: text)
        else:
            llm = get_llm(settings)
        run = run_five(llm, data) if args.agents == "five" else run_agent(llm, data)
    except (LLMError, AgentError) as exc:
        print(f"ERROR: {exc}")
        return 1

    check = check_evidence(run.result, data.alert, data.events, data.threat_intel)
    print(f"Model: {run.model}, attempts: {len(run.attempts)}")
    if args.agents == "five":
        for s in run.trace.stages:
            print(f"  round {s.round}  {s.agent:<14} {s.llm_calls} call(s)  {s.seconds:.1f} s")
        for v in run.trace.rejected:
            print(f"  rejected by {v.decided_by}: {v.statement}  ({v.reason})")
    print(json.dumps(run.result.model_dump(mode="json"), indent=2))
    print(f"\nEvidence check: {'PASSED' if check.valid else 'FAILED'}")
    for problem in check.problems:
        print(f"  - {problem}")
    return 0 if check.valid else 2


if __name__ == "__main__":
    raise SystemExit(main())
