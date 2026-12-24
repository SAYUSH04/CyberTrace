"""Day 12: measure hallucinations. Results go to evaluation/results/ at the repo root.

From the backend folder (venv active):
    python scripts/evaluate.py planted                  # plant known mistakes, count how many are caught (no key)
    python scripts/evaluate.py live --repeat 3          # each scenario 3 times with the LLM from .env
    python scripts/evaluate.py live --canned            # same, with canned answers (quick sanity check)
    python scripts/evaluate.py live a_suspicious_login --repeat 5
    python scripts/evaluate.py live --agents five       # Phase 3: the five-agent version (5 to 8 calls per case)
    python scripts/evaluate.py compare                  # latest single-agent and five-agent live runs side by side
    python scripts/evaluate.py report                   # Day 25: one table for the project report, from the
                                                        # cases in cybertrace.db plus the latest saved runs

Live runs use a temporary database, so cybertrace.db is not touched.
"""

import argparse
import json
import sys
import tempfile
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.config import REPO_ROOT, settings  # noqa: E402
from app.evaluation import live, planted  # noqa: E402
from app.llm import LLMError, describe_gemini_setup, get_llm  # noqa: E402
from app.main import create_app  # noqa: E402
from app.orchestrator.llm_provider import default_llm_for_case, offline_llm  # noqa: E402
from app.scenarios import list_scenarios  # noqa: E402

settings.data_mode = "demo"  # this script is about the practice scenarios

RESULTS = REPO_ROOT / "evaluation" / "results"


def canned(case):
    text = (settings.scenarios_dir / case.log_source / "fake_agent_output.json").read_text(encoding="utf-8")
    return offline_llm(lambda prompt: text)


def save(stem: str, markdown: str, data) -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"{stem}.md").write_text(markdown, encoding="utf-8")
    (RESULTS / f"{stem}.json").write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    print(f"\nSaved evaluation/results/{stem}.md and .json")


def latest(kind: str) -> dict | None:
    files = sorted(RESULTS.glob(f"*-{kind}.json"))
    if not files:
        return None
    print(f"{kind}: {files[-1].name}")
    return json.loads(files[-1].read_text(encoding="utf-8"))["summary"]


def _pct(v) -> str:
    return "n/a" if v is None else f"{v:g}%"


def _dur(v) -> str:
    return "n/a" if v is None else f"{v:g} s"


def report_markdown(d: dict) -> str:
    """Day 25: the evaluation section of the project report."""
    lines = [f"# CyberTrace evaluation, {datetime.now():%d %b %Y}", "",
             "## 1. Hallucination and accuracy on all cases in the database", "",
             "| Source | Cases analysed | First answer passed the evidence check | Hallucination rate (first answer "
             "failed) | Unsupported claims | Evidence coverage | Reviewer agreed (approve vs reject) | Actions "
             "effective |", "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for name, r in [("All", d["cases"]["all"]), *d["cases"]["by_source"].items()]:
        lines.append(f"| {name} | {r['analysed']} | {_pct(r['first_try_pass_rate'])} | {_pct(r['hallucination_rate'])} "
                     f"| {r['first_flagged']} of {r['first_claims']} ({_pct(r['unsupported_claim_rate'])}) "
                     f"| {_pct(r['evidence_coverage'])} | {r['approved']} of {r['approved'] + r['rejected']} "
                     f"({_pct(r['reviewer_agreement'])}) | {r['checks_effective']} of {r['checks_done']} |")
    t, h = d["times_seconds"], d["human_baseline"]
    lines += ["", "## 2. Response time", "", "| Step | CyberTrace median | Worst | Cases | Human baseline |",
              "| --- | --- | --- | --- | --- |"]
    for key, label in [("detect", "Detect"), ("analyse", "Analyse"), ("decide", "Human decision"),
                       ("contain", "Contain")]:
        lines.append(f"| {label} | {_dur(t[key]['median'])} | {_dur(t[key]['max'])} | {t[key]['n']} | "
                     f"{_dur(h.get(key)) if key in ('analyse', 'contain') else '-'} |")
    if h.get("note"):
        lines += ["", f"Human baseline: {h['note']}"]
    saved = d["saved"]
    lines += ["", "## 3. Scenario runs with known right answers", ""]
    run = saved.get("live") or saved.get("canned")
    if run:
        s = run["summary"]
        for key, label in [("severity_accuracy", "Severity accuracy"), ("action_accuracy", "Action accuracy"),
                           ("key_evidence_recall", "Cites all key evidence")]:
            if key in s:
                c = s[key]
                lines.append(f"- {label}: {c['correct']} of {c['judged']}")
        lines.append(f"- First answer passed the evidence check: {s['first_try_pass']} of {s['answered']}; "
                     f"expectations met: {s['expectations_met']} of {s['runs']} (`{run['file']}`)")
    else:
        lines.append("- Not run yet: python scripts/evaluate.py live --repeat 3")
    if saved.get("planted"):
        s = saved["planted"]["summary"]
        lines.append(f"- Planted mistakes caught by the evidence check: {s.get('caught')} of {s.get('planted')}, "
                     f"false alarms {s.get('false_alarms')} (`{saved['planted']['file']}`)")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    p_planted = sub.add_parser("planted", help="plant known mistakes and count how many are caught")
    p_planted.add_argument("scenarios", nargs="*")
    p_live = sub.add_parser("live", help="run scenarios several times through the full pipeline")
    p_live.add_argument("scenarios", nargs="*")
    p_live.add_argument("--repeat", type=int, default=3)
    p_live.add_argument("--canned", action="store_true", help="use canned answers instead of the LLM")
    p_live.add_argument("--agents", choices=["single", "five"], default=settings.agent_mode,
                        help="which version to test (default: AGENT_MODE from .env)")
    sub.add_parser("compare", help="Phase 3: latest single-agent and five-agent live runs side by side")
    sub.add_parser("report", help="one Markdown summary for the project report (Day 25)")
    p_live.add_argument("--pause", type=float, default=None, help="seconds between runs (default 10 live, 20 live with five agents, 0 canned)")
    args = parser.parse_args()
    stamp = datetime.now().strftime("%Y-%m-%d-%H%M")

    if args.command == "report":
        with TestClient(create_app(settings.database_url, default_llm_for_case)) as client:
            data = client.get("/api/evaluation").json()
        md = report_markdown(data)
        print(md)
        save(f"{stamp}-report", md, data)
        return 0

    if args.command == "compare":
        single, five = latest("live"), latest("live-five")
        if not single or not five:
            print("Need one live run of each version first, with the same --repeat:\n"
                  "  python scripts/evaluate.py live --agents single --repeat 1\n"
                  "  python scripts/evaluate.py live --agents five --repeat 1")
            return 1
        md = live.compare(single, five)
        print("\n" + md)
        save(f"{stamp}-compare", md, {"single": single, "five": five})
        return 0

    if args.command == "planted":
        trials = planted.run_planted(args.scenarios or None)
        summary = planted.summarise(trials)
        md = planted.to_markdown(summary)
        print(md)
        save(f"{stamp}-planted", md, {"summary": summary, "trials": [asdict(t) for t in trials]})
        return 0 if summary["caught"] == summary["planted"] and not summary["false_alarms"] else 1

    settings.agent_mode = args.agents
    using_llm = not args.canned
    if using_llm and settings.llm_provider != "gemini":
        print(f"LLM_PROVIDER is {settings.llm_provider!r}, not 'gemini': running with canned answers instead.")
        using_llm = False
    if using_llm:
        # 20 Dec: one tiny call first. If the key or model is wrong, say why now instead of failing every run.
        print(describe_gemini_setup(settings))
        try:
            print(f"Test call OK ({get_llm(settings).ping()})\n")
        except LLMError as exc:
            print(f"\nERROR: the test call to Gemini failed, so no runs were started.\n{exc}")
            return 1
    live_pause = 20.0 if args.agents == "five" else 10.0  # five agents make 5+ calls a run: stay under the per-minute limit
    pause = args.pause if args.pause is not None else (live_pause if using_llm else 0.0)
    scenarios = args.scenarios or list_scenarios()
    cases = len(scenarios) * args.repeat
    if using_llm and args.agents == "five":
        print(f"Five agents: about {5 * cases} to {8 * cases} Gemini calls for these {cases} runs, plus a few retries. "
              "Check your quota first; --repeat 1 is the cheapest full test.\n")
    print(f"{len(scenarios)} scenarios x {args.repeat} runs, {args.agents} agent mode, {'live ' + settings.gemini_model if using_llm else 'canned'}"
          f"{f', {pause:g} s apart' if pause else ''}\n")
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(f"sqlite:///{Path(tmp) / 'eval.db'}", default_llm_for_case if using_llm else canned)
        with TestClient(app) as client:
            runs = live.run_repeated(client, scenarios, args.repeat, pause)
    summary = {**live.summarise(runs), "agent_mode": args.agents}
    title = f"Repeat runs, {args.agents} agent mode, {'live' if using_llm else 'canned'}, {datetime.now():%d %b %Y}"
    md = live.to_markdown(summary, title)
    print("\n" + md)
    # "-five" keeps these apart from the single agent's results, which stay the baseline on the Evaluation page
    kind = ("live" if using_llm else "canned") + ("-five" if args.agents == "five" else "")
    save(f"{stamp}-{kind}", md, {"summary": summary, "runs": [asdict(r) for r in runs]})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
