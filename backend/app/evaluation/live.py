"""Repeat runs: how often does the real model hallucinate, and how often does the retry fix it?

Each scenario goes through the full pipeline N times (same as run_scenarios.py). For every
run we read the audit log to see the FIRST answer's evidence check (before the one retry)
and the final one. Knowledge file section 18 metrics:

- first-try pass rate: answers with no evidence problems before any retry
- final pass rate: after the one retry
- unsupported claim rate: claims flagged by the check / all claims, on first answers
- evidence coverage: claims citing at least one record / all claims, on final answers
- expectations met: the scenario's expected.json checks (key evidence, action, final status...)
"""

import time
from collections import Counter
from dataclasses import dataclass, field

from fastapi.testclient import TestClient

from ..scenario_runner import run_scenario


@dataclass
class Run:
    scenario: str
    attempt: int
    model: str | None
    seconds: float
    status: str | None
    expectations_met: bool
    first_valid: bool | None  # None = no report (case failed)
    final_valid: bool | None
    first_claims: int = 0
    first_flagged: int = 0
    final_claims: int = 0
    final_cited_claims: int = 0
    first_problems: list[str] = field(default_factory=list)
    failed_checks: list[str] = field(default_factory=list)
    error: str | None = None
    # Day 25: accuracy against the scenario's expected.json (None = the scenario does not define it)
    severity_ok: bool | None = None
    action_ok: bool | None = None
    key_evidence_ok: bool | None = None


def _rule(problem: str) -> str:
    """Group a problem message into its rule, for the 'most common problems' table."""
    p = problem
    for key, label in [
        ("does not exist in the evidence", "cites an ID that does not exist"),
        ("timeline time", "timeline time wrong"),
        ("names IP", "names an IP in no evidence"),
        ("but none of the records it cites", "names something its cited records lack"),
        ("states a conclusion", "conclusion stated as observation"),
        ("FAILED lookup", "failed lookup treated as a result"),
        ("unknowns do not", "failure missing from unknowns"),
        ("could not be searched", "missing log source not in unknowns"),
        ("no claim cites a record containing the action target", "action target not backed by a claim"),
        ("action target", "action target not in evidence"),
        ("affected ", "affected entity not in evidence"),
    ]:
        if key in p:
            return label
    return "other"


def _one(client: TestClient, name: str, attempt: int) -> Run:
    start = time.monotonic()
    report = run_scenario(client, name)
    seconds = time.monotonic() - start
    run = Run(scenario=name, attempt=attempt, model=report.model, seconds=round(seconds, 1),
              status=report.final_status, expectations_met=report.passed, first_valid=None, final_valid=None,
              failed_checks=[f"{c.name}: {c.detail}" if c.detail else c.name for c in report.checks if not c.passed])
    checks = {c.name: c.passed for c in report.checks}
    run.severity_ok = checks.get("severity acceptable")
    run.action_ok = checks.get("action acceptable")
    run.key_evidence_ok = checks.get("cites the key evidence")
    if not report.case_id:
        return run
    audit = client.get(f"/api/cases/{report.case_id}/audit").json()
    # only the first analysis (scenario C asks for more evidence, which runs a second one)
    first_report = next((i for i, a in enumerate(audit) if a["stage"] == "report"), None)
    if first_report is None:
        fail = next((a["message"] for a in audit if a["stage"] == "status" and "failed" in a["message"].lower()), None)
        run.error = fail or "no report"
        return run
    first_part = audit[: first_report + 1]
    retry = next((a for a in first_part if a["stage"] == "evidence_check" and "asking the agent" in a["message"]), None)
    final = [a for a in first_part if a["stage"] == "evidence_check"][-1]["data"]
    final_answer = audit[first_report]["data"]["agent_result"]
    first_answer = retry["data"]["first_answer"] if retry else final_answer
    first_check = retry["data"] if retry else final

    run.first_valid = retry is None
    run.final_valid = final["valid"]
    run.first_problems = first_check.get("problems", [])
    run.first_claims = len(first_answer["claims"])
    run.first_flagged = len(first_check.get("flagged_claim_ids", []))
    run.final_claims = len(final_answer["claims"])
    run.final_cited_claims = sum(1 for c in final_answer["claims"] if c["evidence_event_ids"])
    return run


def run_repeated(client: TestClient, scenarios: list[str], repeat: int, pause: float = 0.0,
                 progress=print) -> list[Run]:
    runs = []
    for attempt in range(1, repeat + 1):
        for name in scenarios:
            if runs and pause:
                time.sleep(pause)
            run = _one(client, name, attempt)
            runs.append(run)
            progress(f"{name} #{attempt}: {'met' if run.expectations_met else 'NOT met'}, first try "
                     f"{'ok' if run.first_valid else 'problems' if run.first_valid is False else 'no report'}, "
                     f"{run.seconds:.0f} s, model {run.model}" + (f"\n    error: {run.error}" if run.error else ""))
    return runs


def summarise(runs: list[Run]) -> dict:
    answered = [r for r in runs if r.first_valid is not None]
    first_claims = sum(r.first_claims for r in answered)
    final_claims = sum(r.final_claims for r in answered)
    by_scenario = {}
    for r in runs:
        s = by_scenario.setdefault(r.scenario, {"runs": 0, "met": 0, "first_ok": 0, "final_ok": 0, "failed": 0})
        s["runs"] += 1
        s["met"] += r.expectations_met
        s["first_ok"] += bool(r.first_valid)
        s["final_ok"] += bool(r.final_valid)
        s["failed"] += r.first_valid is None
    rules = Counter(_rule(p) for r in answered for p in r.first_problems)
    models = Counter(r.model for r in answered if r.model)
    errors = Counter(r.error for r in runs if r.error)
    # Day 13: which expectation checks fail most, and which actions were not acceptable (scenario: action)
    failed = Counter(f.split(":", 1)[0] for r in runs for f in r.failed_checks)
    wrong_actions = Counter(f"{r.scenario}: {f.split(':', 1)[1].strip()}" for r in runs for f in r.failed_checks
                            if f.startswith("action acceptable:"))
    def accuracy(attr: str) -> dict:
        judged = [getattr(r, attr) for r in runs if getattr(r, attr) is not None]
        return {"correct": sum(judged), "judged": len(judged)}

    return {
        "runs": len(runs),
        "severity_accuracy": accuracy("severity_ok"),
        "action_accuracy": accuracy("action_ok"),
        "key_evidence_recall": accuracy("key_evidence_ok"),
        "answered": len(answered),
        "case_failures": len(runs) - len(answered),
        "first_try_pass": sum(bool(r.first_valid) for r in answered),
        "final_pass": sum(bool(r.final_valid) for r in answered),
        "expectations_met": sum(r.expectations_met for r in runs),
        "first_claims": first_claims,
        "first_flagged": sum(r.first_flagged for r in answered),
        "final_claims": final_claims,
        "final_cited_claims": sum(r.final_cited_claims for r in answered),
        "avg_seconds": round(sum(r.seconds for r in runs) / len(runs), 1) if runs else 0,
        "models": dict(models),
        "problem_rules": dict(rules.most_common()),
        "errors": dict(errors.most_common()),
        "failed_checks": dict(failed.most_common()),
        "wrong_actions": dict(wrong_actions.most_common()),
        "by_scenario": by_scenario,
    }


def to_markdown(s: dict, title: str) -> str:
    def pct(a, b):
        return f"{100 * a / b:.0f}%" if b else "n/a"

    lines = [
        f"## {title}",
        "",
        f"{s['runs']} runs ({', '.join(f'{m}: {n}' for m, n in s['models'].items()) or 'no answers'}); "
        f"{s['case_failures']} ended with no report (LLM error); average {s['avg_seconds']} s per run.",
        "",
        "| Metric | Result |",
        "| --- | --- |",
        f"| First answer passes the evidence check | {s['first_try_pass']} of {s['answered']} "
        f"({pct(s['first_try_pass'], s['answered'])}) |",
        f"| Passes after the one retry | {s['final_pass']} of {s['answered']} ({pct(s['final_pass'], s['answered'])}) |",
        f"| Unsupported claim rate (first answers) | {s['first_flagged']} of {s['first_claims']} claims "
        f"({pct(s['first_flagged'], s['first_claims'])}) |",
        f"| Evidence coverage (final answers) | {s['final_cited_claims']} of {s['final_claims']} claims cite a record "
        f"({pct(s['final_cited_claims'], s['final_claims'])}) |",
        *[f"| {label} | {s[k]['correct']} of {s[k]['judged']} ({pct(s[k]['correct'], s[k]['judged'])}) |"
          for k, label in [("severity_accuracy", "Severity accuracy (within the expected range)"),
                           ("action_accuracy", "Action accuracy (an acceptable action and target)"),
                           ("key_evidence_recall", "Cites all the key evidence")] if k in s],
        f"| Scenario expectations met | {s['expectations_met']} of {s['runs']} ({pct(s['expectations_met'], s['runs'])}) |",
        "",
        "| Scenario | Runs | Expectations met | First try OK | OK after retry | No report |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for name, b in s["by_scenario"].items():
        lines.append(f"| {name} | {b['runs']} | {b['met']} | {b['first_ok']} | {b['final_ok']} | {b['failed']} |")
    if s.get("errors"):  # 20 Dec: say WHY runs had no report, instead of only counting them
        lines += ["", "Why runs ended with no report:", "", "| Error | Runs |", "| --- | --- |"]
        lines += [f"| {e.replace('|', '/')} | {n} |" for e, n in s["errors"].items()]
    if s.get("failed_checks"):
        lines += ["", "Expectation checks that failed:", "", "| Check | Runs |", "| --- | --- |"]
        lines += [f"| {c} | {n} |" for c, n in s["failed_checks"].items()]
    if s.get("wrong_actions"):
        lines += ["", "Actions that were not acceptable:", "", "| Scenario: proposed action | Runs |", "| --- | --- |"]
        lines += [f"| {a.replace('|', '/')} | {n} |" for a, n in s["wrong_actions"].items()]
    if s["problem_rules"]:
        lines += ["", "Problems found in first answers:", "", "| Rule broken | Times |", "| --- | --- |"]
        lines += [f"| {rule} | {n} |" for rule, n in s["problem_rules"].items()]
    return "\n".join(lines) + "\n"
