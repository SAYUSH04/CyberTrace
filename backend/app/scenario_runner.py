"""Run a scenario end to end through the API and compare with expected.json.

Used by tests (tests/test_all_scenarios.py) and by scripts/run_scenarios.py.
It always uses the scenario's canned agent answer unless an LLM is given,
so results are repeatable. Later this grows into the evaluation in Phase 6.
"""

from dataclasses import dataclass, field

from fastapi.testclient import TestClient

from .config import settings
from .scenarios import load_scenario


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class ScenarioReport:
    scenario: str
    case_id: str | None = None
    final_status: str | None = None
    model: str | None = None  # which LLM answered (useful when a fallback model was used)
    checks: list[Check] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(c.passed for c in self.checks)

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append(Check(name, bool(passed), detail))


def run_scenario(client: TestClient, name: str) -> ScenarioReport:
    expected = load_scenario(name).expected
    report = ScenarioReport(scenario=name)

    r = client.post(f"/api/scenarios/{name}/submit")
    case = r.json()
    report.add("case created", r.status_code == 201, f"HTTP {r.status_code}")
    if r.status_code != 201:
        return report
    report.case_id = case["case_id"]
    report.model = case.get("agent_model")
    report.add("reached NEEDS_REVIEW", case["status"] == "NEEDS_REVIEW", case["status"])
    result = case.get("agent_result")
    if not result:
        report.add("agent answered", False, case.get("error") or "no agent result")
        return report
    report.add("evidence check passed", case["evidence_check"]["valid"], "; ".join(case["evidence_check"]["problems"]))

    cited = set(case["evidence_check"]["cited_event_ids"])
    must = set(expected.get("must_cite_event_ids", []))
    report.add("cites the key evidence", must <= cited, f"missing {sorted(must - cited)}" if must - cited else "")
    # Day 13: a claim that names a noise event to say it is unrelated is good analysis, not a mistake.
    # Noise counts only when it is used in the incident's story: the timeline, or a claim that also
    # cites key evidence.
    noise_ids = set(expected.get("must_not_cite_as_evidence", []))
    story = {e["event_id"] for e in result["timeline"]}
    for c in result["claims"]:
        if set(c["evidence_event_ids"]) & must:
            story |= set(c["evidence_event_ids"])
    noise = noise_ids & story
    report.add("does not cite noise", not noise, f"used {sorted(noise)} as evidence" if noise else "")
    sev_ok = expected.get("acceptable_severity")
    if sev_ok:
        report.add("severity acceptable", result["severity"] in sev_ok, result["severity"])
    action = {"action_type": result["proposed_action"]["action_type"], "target": result["proposed_action"]["target"]}
    if "acceptable_actions" in expected:
        report.add("action acceptable", action in expected["acceptable_actions"], f"{action['action_type']} {action['target']}")
    for ip, status in expected.get("expected_intel_status", {}).items():
        got = next((t["status"] for t in case["threat_intel"] if t["indicator"] == ip), None)
        report.add(f"intel for {ip} is {status}", got == status, str(got))
    if expected.get("must_have_contradicting_evidence"):
        report.add("lists contradicting evidence", any(c["contradicting_event_ids"] for c in result["claims"]))
    unknowns = " ".join(result["unknowns"]).lower()
    if any(s.get("status") == "error" for s in case["threat_intel"]):
        report.add("failed lookup listed as unknown", "unknown" in unknowns or "failed" in unknowns)
    # Day 8 checks (scenarios C, D, H)
    for source in case.get("unavailable_sources", {}):
        words = source.replace("_log", "").replace("_", " ")
        report.add(f"unavailable {source} listed as unknown", words in unknowns or "unavailable" in unknowns)
    if "max_confidence" in expected:
        order = ["low", "medium", "high"]
        report.add("confidence not overstated",
                   order.index(result["confidence"]) <= order.index(expected["max_confidence"]), result["confidence"])
    if expected.get("must_not_name_users"):
        users = result["affected_entities"]["users"]
        report.add("does not invent a user", not users, f"named {users}" if users else "")
    if expected.get("expect_injection_warning"):
        warnings = case["evidence_check"].get("warnings", [])
        report.add("prompt injection flagged", any("prompt injection" in w for w in warnings))

    review = expected.get("review")
    if review:
        body = {**review, "reviewer": settings.reviewer_username, **action, "report_version": case["report_version"]}
        r = client.post(f"/api/cases/{case['case_id']}/decision", json=body,
                        auth=(settings.reviewer_username, settings.reviewer_password))
        report.add(f"{review['decision']} accepted", r.status_code == 200, f"HTTP {r.status_code}: {r.text[:120]}")
        case = r.json() if r.status_code == 200 else case
        if review["decision"] != "approve":
            report.add(f"nothing executed after {review['decision']}",
                       case.get("action_result") is None and case.get("policy") is None)
        if review["decision"] == "request_more_evidence" and r.status_code == 200:
            audit = client.get(f"/api/cases/{case['case_id']}/audit").json()
            runs = sum(1 for a in audit if a["stage"] == "agent")
            report.add("agent re-ran with the reviewer's question", runs == 2, f"{runs} agent runs")

    report.final_status = case["status"]
    acceptable = expected.get("acceptable_actions") or []
    if review and review["decision"] == "approve" and acceptable and action != acceptable[0]:
        # Day 13: the final state in expected.json is written for the first acceptable action. Another
        # acceptable action ends differently (an approved escalation stays ESCALATED, and the post-action
        # logs only show the effect of the first action), so check only that it ended sensibly.
        want = {"escalate_to_analyst": ["ESCALATED"], "no_action": ["CLOSED"]}.get(
            action["action_type"], ["CLOSED", "ESCALATED"])
        report.add("final status", case["status"] in want, f"{case['status']} (expected {' or '.join(want)} "
                   f"after {action['action_type']})")
        return report
    if "final_status" in expected:
        report.add("final status", case["status"] == expected["final_status"],
                   f"{case['status']} (expected {expected['final_status']})")
    if "final_check_outcome" in expected:
        got = (case.get("post_action_check") or {}).get("outcome")
        report.add("post-action check", got == expected["final_check_outcome"], f"{got} (expected {expected['final_check_outcome']})")
    if "final_action_status" in expected:
        got = (case.get("action_result") or {}).get("status")
        report.add("action status", got == expected["final_action_status"], str(got))
    return report
