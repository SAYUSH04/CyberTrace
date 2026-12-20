"""Every scenario in data/scenarios must pass end to end with its canned agent answer."""

import pytest

from app.scenario_runner import run_scenario
from app.scenarios import list_scenarios


@pytest.mark.parametrize("name", list_scenarios())
def test_scenario_end_to_end(client, name):
    report = run_scenario(client, name)
    failed = [f"{c.name}: {c.detail}" for c in report.checks if not c.passed]
    assert not failed, f"{name}: {failed}"


def test_scenarios_cover_the_main_outcomes():
    names = list_scenarios()
    assert {"a_suspicious_login", "c_incomplete_evidence", "d_contradictory_evidence", "e_intel_lookup_fails",
            "f_reviewer_rejects", "g_action_fails", "h_prompt_injection"} <= set(names)


def _answer_with(name, **changes):
    """The canned answer of a scenario with some fields changed (stands in for a live model's answer)."""
    import json

    from app.config import settings
    from app.llm import FakeLLM

    data = json.loads((settings.scenarios_dir / name / "fake_agent_output.json").read_text(encoding="utf-8"))
    for key, value in changes.items():
        data[key] = value(data[key]) if callable(value) else value
    return lambda case: FakeLLM(lambda system, prompt: json.dumps(data))


def test_another_acceptable_action_still_meets_expectations(make_client):
    """Day 13: approving escalate_to_analyst in scenario A ends ESCALATED, not CLOSED; that is right."""
    action = {"action_type": "escalate_to_analyst", "target": None, "reason": "r", "expected_benefit": "b",
              "possible_impact": "i", "reversible": True}
    report = run_scenario(make_client(_answer_with("a_suspicious_login", proposed_action=action)), "a_suspicious_login")
    failed = [f"{c.name}: {c.detail}" for c in report.checks if not c.passed]
    assert not failed and report.final_status == "ESCALATED"


def test_naming_noise_as_unrelated_is_not_citing_noise(make_client):
    def add_noise_claim(claims):
        return [*claims, {"claim_id": "C99", "statement": "E107 is a normal login by another user, unrelated.",
                          "claim_type": "observation", "evidence_event_ids": ["E107"], "contradicting_event_ids": []}]

    report = run_scenario(make_client(_answer_with("a_suspicious_login", claims=add_noise_claim)), "a_suspicious_login")
    noise = next(c for c in report.checks if c.name == "does not cite noise")
    assert noise.passed, noise.detail
