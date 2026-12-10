from app.evidence import check_evidence
from app.schemas import AgentResult

from .helpers import canned_output, scenario_input


def check(result_dict: dict):
    data = scenario_input()
    return check_evidence(AgentResult.model_validate(result_dict), data.alert, data.events, data.threat_intel)


def test_canned_answer_passes():
    result = check(canned_output())
    assert result.valid, result.problems
    assert "T1" in result.cited_event_ids


def test_invented_event_id_is_caught():
    answer = canned_output()
    answer["claims"][0]["evidence_event_ids"].append("E999")
    result = check(answer)
    assert not result.valid
    assert result.missing_event_ids == ["E999"]


def test_wrong_timeline_time_is_caught():
    answer = canned_output()
    answer["timeline"][3]["timestamp"] = "2026-12-01T03:00:00Z"
    result = check(answer)
    assert not result.valid
    assert any("E106" in p for p in result.problems)


def test_invented_action_target_is_caught():
    answer = canned_output()
    answer["proposed_action"]["target"] = "192.0.2.55"
    result = check(answer)
    assert not result.valid
    assert any("192.0.2.55" in p for p in result.problems)


def test_noise_event_cited_is_flagged_as_missing():
    answer = canned_output()
    answer["claims"][0]["evidence_event_ids"].append("E110")  # exists in the scenario, but was never given
    assert check(answer).missing_event_ids == ["E110"]
