"""Phase 3: the five-agent workflow with scripted answers (no Gemini)."""

import json

import pytest
from pydantic import ValidationError

from app.agents.five import run_five
from app.agents.offline import OfflineFiveAgents
from app.agents.reporting.agent import SYSTEM as REPORTING_SYSTEM
from app.agents.single import AgentError
from app.config import Settings, settings
from app.orchestrator.llm_provider import default_llm_for_case, offline_llm
from app.scenario_runner import run_scenario
from app.scenarios import list_scenarios
from app.schemas import ProposedAction
from app.schemas.five_agents import (
    ClaimReview,
    ClaimStatus,
    CorrelationResult,
    Finding,
    InvestigationResult,
    ReportingResult,
    TriageResult,
    VerifierResult,
)

from .helpers import canned_output, scenario_input

A = "a_suspicious_login"


class Scripted(OfflineFiveAgents):
    """The offline agents, with a hook to change an agent's nth answer: edits[(schema, n)] = function."""

    def __init__(self, scenario=A, edits=None):
        text = json.dumps(canned_output(scenario))
        super().__init__(lambda prompt: text)
        self.edits = edits or {}
        self.count = {}

    def _answer(self, prompt, schema):
        n = self.count[schema] = self.count.get(schema, 0) + 1
        answer = super()._answer(prompt, schema).model_copy(deep=True)
        edit = self.edits.get((schema, n)) or self.edits.get((schema, "always"))
        return (edit(answer) or answer) if edit else answer

    @property
    def order(self):
        return [c["schema"].removesuffix("Result") for c in self.calls]


def verdict(claim_id, status):
    def edit(answer):
        for r in answer.reviews:
            if r.claim_id == claim_id:
                r.status, r.reason = ClaimStatus(status), "scripted"
    return edit


def invent(answer):
    answer.observations.append(Finding(statement="A login came from 203.0.113.99.", evidence_event_ids=["E999"]))


@pytest.fixture
def five(monkeypatch):
    monkeypatch.setattr(settings, "agent_mode", "five")


def test_clean_run_takes_five_calls_and_keeps_all_claims():
    llm = Scripted()
    run = run_five(llm, scenario_input())
    assert llm.order == ["Triage", "Investigation", "Correlation", "Verifier", "Reporting"]
    assert run.trace.llm_calls == 5 and run.trace.rejected == []
    assert [c.claim_id for c in run.result.claims] == ["O1", "O2", "O3", "O4", "O5", "I1", "I2", "R1"]


def test_triage_does_not_see_the_logs():
    llm = Scripted()
    run_five(llm, scenario_input())
    assert "log_events" not in llm.calls[0]["prompt"]


def test_invented_observation_goes_back_once_without_spending_a_verifier_call():
    llm = Scripted(edits={(InvestigationResult, 1): invent})
    run = run_five(llm, scenario_input())
    assert llm.order == ["Triage", "Investigation", "Correlation", "Investigation", "Correlation", "Verifier",
                         "Reporting"]
    assert "E999" in llm.calls[3]["prompt"].split("<problems>")[1]
    assert "E999" not in run.result.model_dump_json()
    assert [(v.decided_by, v.round) for v in run.trace.rejected] == [("code", 1)]  # still visible in the trace


def test_claim_still_invented_after_the_correction_is_removed():
    llm = Scripted(edits={(InvestigationResult, "always"): invent})
    run = run_five(llm, scenario_input())
    assert "E999" not in run.result.model_dump_json()
    assert llm.calls[-1]["schema"] == "ReportingResult" and "E999" not in llm.calls[-1]["prompt"]
    assert [v.round for v in run.trace.rejected] == [1, 2]


def test_verifier_cannot_overrule_a_code_check():
    llm = Scripted(edits={(InvestigationResult, "always"): invent})  # the offline Verifier says "verified" to all
    run_five(llm, scenario_input())
    reviewed = llm.calls[llm.order.index("Verifier")]["prompt"].split("<earlier_agents>")[1]
    assert "E999" not in reviewed


def test_rejected_inference_only_repeats_correlation_and_is_dropped():
    llm = Scripted(edits={(VerifierResult, "always"): verdict("I2", "contradicted")})
    run = run_five(llm, scenario_input())
    assert llm.order == ["Triage", "Investigation", "Correlation", "Verifier", "Correlation", "Verifier", "Reporting"]
    dropped = run.trace.rejected[-1]
    assert dropped.claim_id == "I2" and dropped.statement not in run.result.model_dump_json()
    assert dropped.statement not in llm.calls[-1]["prompt"]


def test_worst_case_is_eight_calls():
    llm = Scripted(edits={(VerifierResult, "always"): verdict("O2", "unsupported")})
    assert run_five(llm, scenario_input()).trace.llm_calls == len(llm.calls) == 8


def test_uncited_observation_is_rejected_not_a_crash():
    def uncite(answer):
        answer.observations[1].evidence_event_ids = []
    run = run_five(Scripted(edits={(InvestigationResult, "always"): uncite}), scenario_input())
    assert "cites no record" in run.trace.rejected[-1].reason
    assert "O2" not in [c.claim_id for c in run.result.claims]


def test_claim_the_verifier_skipped_is_not_called_verified():
    def skip(answer):
        answer.reviews = [r for r in answer.reviews if r.claim_id != "O1"]
    run = run_five(Scripted(edits={(VerifierResult, 1): skip}), scenario_input())
    assert next(v for v in run.trace.verdicts if v.claim_id == "O1").status == "insufficient_evidence"


def test_everything_rejected_fails_visibly():
    def reject_all(answer):
        answer.reviews = [ClaimReview(claim_id=r.claim_id, status="unsupported", reason="no") for r in answer.reviews]
    with pytest.raises(AgentError, match="rejected every claim"):
        run_five(Scripted(edits={(VerifierResult, "always"): reject_all}), scenario_input())


def test_code_fills_in_times_and_failed_lookups_and_removes_invented_entities():
    def forget(answer):
        answer.unknowns = []

    def add(answer):
        answer.affected_entities.users.append("ghost")
        answer.timeline[0].event_id = "E999"
    data = scenario_input("e_intel_lookup_fails")
    run = run_five(Scripted("e_intel_lookup_fails", {(InvestigationResult, 1): forget, (CorrelationResult, 1): add}), data)
    times = {e.event_id: e.timestamp for e in data.events}
    assert run.result.timeline and all(t.timestamp == times[t.event_id] for t in run.result.timeline)
    assert "ghost" not in run.result.affected_entities.users
    assert any("is unknown: lookup" in u for u in run.result.unknowns)
    assert len(run.trace.code_fixes) == 3


def test_invalid_json_is_asked_again_and_counted():
    class Broken(Scripted):
        def generate_json(self, system, prompt, schema):
            answer = super().generate_json(system, prompt, schema)
            return "{}" if schema is TriageResult and len(self.calls) == 1 else answer
    run = run_five(Broken(), scenario_input())
    assert run.trace.stages[0].llm_calls == 2 and run.trace.stages[0].errors


def test_reporting_uses_the_single_agents_tuned_action_rules():
    assert "8a. Choosing the action" in REPORTING_SYSTEM and "9a." in REPORTING_SYSTEM
    assert "\n10. " not in REPORTING_SYSTEM


@pytest.mark.parametrize("name", list_scenarios())
def test_every_scenario_runs_end_to_end(five, make_client, name):
    client = make_client(lambda case: offline_llm(lambda prompt: json.dumps(canned_output(case.log_source))))
    report = run_scenario(client, name)
    assert report.passed, [c for c in report.checks if not c.passed]
    case = client.get(f"/api/cases/{report.case_id}").json()
    assert case["agent_trace"]["triage"] and case["agent_result"]


def test_final_check_failure_repeats_only_reporting(five, make_client):
    def wrong_target(answer):
        answer.proposed_action = ProposedAction(**{**answer.proposed_action.model_dump(), "action_type": "block_ip",
                                                   "target": "192.0.2.200"})
    llm = Scripted(edits={(ReportingResult, 1): wrong_target})
    client = make_client(lambda case: llm)
    case = client.post(f"/api/scenarios/{A}/submit").json()
    assert case["status"] == "NEEDS_REVIEW" and case["evidence_check"]["valid"]
    assert llm.order[-2:] == ["Reporting", "Reporting"] and len(llm.calls) == 6
    assert "192.0.2.200" in llm.calls[-1]["prompt"].split("<problems>")[1]
    audit = client.get(f"/api/cases/{case['case_id']}/audit").json()
    report = next(a for a in audit if a["stage"] == "report")
    assert report["data"]["llm_calls"] == 6 and report["data"]["agent_mode"] == "five"


def test_rejected_uncited_claim_survives_the_database(five, make_client):
    """An uncited observation is an invalid Claim; the trace must still load from the database."""
    def uncite(answer):
        answer.observations[1].evidence_event_ids = []
    client = make_client(lambda case: Scripted(edits={(InvestigationResult, "always"): uncite}))
    case = client.post(f"/api/scenarios/{A}/submit").json()
    again = client.get(f"/api/cases/{case['case_id']}")
    assert again.status_code == 200 and len(again.json()["agent_trace"]["rejected"]) == 2


def test_single_agent_stays_the_default(client):
    assert Settings.model_fields["agent_mode"].default == "single"
    case = client.post(f"/api/scenarios/{A}/submit").json()
    assert case["agent_trace"] is None
    assert Settings(agent_mode=" Five ").agent_mode == "five"
    with pytest.raises(ValidationError):
        Settings(agent_mode="fiev")


def test_default_provider_follows_the_mode(monkeypatch):
    monkeypatch.setattr(settings, "llm_provider", "fake")
    case = type("C", (), {"log_source": A})()
    assert not isinstance(default_llm_for_case(case), OfflineFiveAgents)
    monkeypatch.setattr(settings, "agent_mode", "five")
    assert isinstance(default_llm_for_case(case), OfflineFiveAgents)


def test_evaluation_counts_calls_and_rejected_claims_and_compares(five, make_client, monkeypatch):
    from app.evaluation import live

    client = make_client(lambda case: Scripted(edits={(InvestigationResult, 1): invent}))
    fives = live.summarise(live.run_repeated(client, [A], 1, progress=lambda line: None))
    assert (fives["avg_llm_calls"], fives["rejected_by_code"], fives["rejected_by_verifier"]) == (7, 1, 0)
    monkeypatch.setattr(settings, "agent_mode", "single")
    single = live.summarise(live.run_repeated(make_client(), [A], 1, progress=lambda line: None))
    assert single["avg_llm_calls"] == 1
    md = live.compare(single, fives)
    assert "| LLM calls per report | 1.0 | 7.0 |" in md and "Not a fair comparison" not in md
