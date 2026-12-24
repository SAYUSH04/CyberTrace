"""Day 25: evaluation numbers from the cases in the database (scenarios, the lab and Wazuh).

Scenario runs have a known right answer (expected.json, see live.py). Real cases do not, so here
the measures are the ones a SOC can take on real work:

- hallucination: how often the AI's FIRST answer failed the evidence check, and the share of
  its claims the check flagged (unsupported claims)
- reviewer agreement: how often the human approved the action the AI proposed, out of the
  cases decided with approve or reject (the human is the judge of accuracy on real cases)
- outcome: approved actions that ran, and how many the post-action check found effective
- speed: time to detect, analyse, decide and contain, next to a human baseline if one is set
"""

from ..config import settings
from ..origin import LAB, PRACTICE, REAL, origin_of
from ..schemas import Case

GROUPS = {REAL: "Real computers", LAB: "Attack lab", PRACTICE: "Practice scenarios"}


def _group(case: Case) -> str:
    return GROUPS[origin_of(case)]


def _empty() -> dict:
    return {"cases": 0, "analysed": 0, "first_try_pass": 0, "final_pass": 0, "first_claims": 0, "first_flagged": 0,
            "final_claims": 0, "final_cited_claims": 0, "approved": 0, "rejected": 0, "escalated": 0,
            "more_evidence": 0, "actions_run": 0, "actions_failed": 0, "actions_recommended": 0,
            "checks_effective": 0, "checks_done": 0}


def _add(t: dict, case: Case, audit: list[dict]) -> None:
    t["cases"] += 1
    if case.agent_result is None:
        return
    t["analysed"] += 1
    first_report = next((i for i, a in enumerate(audit) if a["stage"] == "report"), len(audit))
    retry = next((a for a in audit[:first_report] if a["stage"] == "evidence_check"
                  and "first_answer" in a["data"]), None)
    if retry is None:
        t["first_try_pass"] += 1
        first_claims = len(case.agent_result.claims) if not case.report_history else None
        flagged = 0
    else:
        first_claims = len(retry["data"].get("first_answer", {}).get("claims", []))
        flagged = len(retry["data"].get("flagged_claim_ids", []))
    if first_claims is None:  # re-analysed later: use the first report kept in the history
        first_claims = len(case.report_history[0].agent_result.claims)
    t["first_claims"] += first_claims
    t["first_flagged"] += flagged
    if case.evidence_check and case.evidence_check.valid:
        t["final_pass"] += 1
    t["final_claims"] += len(case.agent_result.claims)
    t["final_cited_claims"] += sum(1 for c in case.agent_result.claims if c.evidence_event_ids)
    if case.decision:
        key = {"approve": "approved", "reject": "rejected", "escalate": "escalated",
               "request_more_evidence": "more_evidence"}[case.decision.decision.value]
        t[key] += 1
    if case.action_result:
        status = case.action_result.status.value
        t[{"succeeded": "actions_run", "failed": "actions_failed", "recommended": "actions_recommended"}[status]] += 1
    if case.post_action_check:
        t["checks_done"] += 1
        t["checks_effective"] += case.post_action_check.outcome.value == "effective"


def _rates(t: dict) -> dict:
    def pct(a: int, b: int) -> float | None:
        return round(100 * a / b, 1) if b else None

    return {**t,
            "first_try_pass_rate": pct(t["first_try_pass"], t["analysed"]),
            "hallucination_rate": pct(t["analysed"] - t["first_try_pass"], t["analysed"]),
            "unsupported_claim_rate": pct(t["first_flagged"], t["first_claims"]),
            "final_pass_rate": pct(t["final_pass"], t["analysed"]),
            "evidence_coverage": pct(t["final_cited_claims"], t["final_claims"]),
            "reviewer_agreement": pct(t["approved"], t["approved"] + t["rejected"]),
            "action_success_rate": pct(t["actions_run"], t["actions_run"] + t["actions_failed"]),
            "effective_rate": pct(t["checks_effective"], t["checks_done"])}


def evaluate_cases(cases: list[Case], audit_for) -> dict:
    """Totals and rates for all cases and per source. audit_for(case_id) -> audit entries."""
    total, groups = _empty(), {}
    for case in cases:
        audit = audit_for(case.case_id)
        _add(total, case, audit)
        _add(groups.setdefault(_group(case), _empty()), case, audit)
    return {"all": _rates(total), "by_source": {k: _rates(v) for k, v in sorted(groups.items())}}


def human_baseline() -> dict:
    """Times measured by the team doing the same work by hand (HUMAN_*_SECONDS in .env); None = not measured."""
    return {"analyse": settings.human_analyse_seconds, "contain": settings.human_contain_seconds,
            "note": settings.human_baseline_note}
