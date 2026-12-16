"""Rules the schemas must enforce. Run with:  pytest  (from the backend folder)."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.schemas import (
    ActionType,
    AgentResult,
    AlertIn,
    CaseStatus,
    Claim,
    DecisionIn,
    NormalisedEvent,
    ProposedAction,
    can_transition,
)


def good_result(**overrides) -> dict:
    data = {
        "alert_category": "Suspicious authentication activity",
        "severity": "high",
        "confidence": "medium",
        "confidence_reason": "Failed logins then success from a new IP; MFA result unknown.",
        "summary": "Possible password guessing against user01.",
        "affected_entities": {"users": ["user01"], "hosts": ["workstation-01"], "ips": ["203.0.113.10"]},
        "timeline": [{"timestamp": "2026-12-01T02:15:12Z", "event_id": "E106", "description": "Login succeeded"}],
        "claims": [
            {"claim_id": "C1", "statement": "5 failed logins", "claim_type": "observation",
             "evidence_event_ids": ["E101", "E102", "E103", "E104", "E105"]},
            {"claim_id": "C2", "statement": "Account may be compromised", "claim_type": "inference",
             "evidence_event_ids": ["E106"]},
        ],
        "unknowns": ["MFA result for E106"],
        "proposed_action": {
            "action_type": "block_ip", "target": "203.0.113.10", "reason": "Source of the failed logins",
            "expected_benefit": "Stops further attempts", "possible_impact": "None expected; external IP",
            "reversible": True,
        },
    }
    data.update(overrides)
    return data


def test_valid_agent_result_and_cited_ids():
    result = AgentResult.model_validate(good_result())
    assert result.cited_event_ids() == {"E101", "E102", "E103", "E104", "E105", "E106"}


def test_observation_without_evidence_is_rejected():
    with pytest.raises(ValidationError, match="must cite at least one event ID"):
        Claim(claim_id="C1", statement="5 failed logins", claim_type="observation")


def test_inference_without_evidence_is_allowed():
    claim = Claim(claim_id="C9", statement="Might be a test account", claim_type="inference")
    assert claim.evidence_event_ids == []


def test_agent_result_needs_at_least_one_claim():
    with pytest.raises(ValidationError):
        AgentResult.model_validate(good_result(claims=[]))


def test_unknown_fields_are_rejected():
    with pytest.raises(ValidationError):
        AgentResult.model_validate(good_result(made_up_field="x"))


def test_block_ip_needs_target():
    with pytest.raises(ValidationError, match="needs a target"):
        ProposedAction(action_type="block_ip", reason="r", expected_benefit="b", possible_impact="i", reversible=True)


def test_escalate_needs_no_target():
    action = ProposedAction(action_type="escalate_to_analyst", reason="r", expected_benefit="b",
                            possible_impact="i", reversible=True)
    assert action.target is None


def test_timestamp_without_timezone_is_rejected():
    with pytest.raises(ValidationError, match="timezone"):
        AlertIn(alert_id="1", source="s", rule_name="r", description="d", timestamp="2026-12-01T02:10:00")


def test_event_id_format():
    with pytest.raises(ValidationError):
        NormalisedEvent(event_id="101", timestamp=datetime.now(UTC), source="s", event_type="t")


def test_decision_must_match_exact_action_and_target():
    proposed = ProposedAction.model_validate(good_result()["proposed_action"])
    same = DecisionIn(decision="approve", reviewer="r", reason="ok", action_type="block_ip", target="203.0.113.10",
                      report_version=1)
    other_target = same.model_copy(update={"target": "203.0.113.99"})
    other_action = same.model_copy(update={"action_type": ActionType.DISABLE_ACCOUNT})
    assert same.matches(proposed)
    assert not other_target.matches(proposed)
    assert not other_action.matches(proposed)


@pytest.mark.parametrize(
    ("current", "new", "allowed"),
    [
        (CaseStatus.RECEIVED, CaseStatus.ANALYSING, True),
        (CaseStatus.ANALYSING, CaseStatus.NEEDS_REVIEW, True),
        (CaseStatus.NEEDS_REVIEW, CaseStatus.APPROVED, True),
        (CaseStatus.REJECTED, CaseStatus.ACTION_EXECUTED, False),  # rejected actions never run
        (CaseStatus.ANALYSING, CaseStatus.APPROVED, False),  # no approval without review
        (CaseStatus.CLOSED, CaseStatus.ANALYSING, False),
    ],
)
def test_case_transitions(current, new, allowed):
    assert can_transition(current, new) is allowed
