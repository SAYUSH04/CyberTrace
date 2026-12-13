"""The whole MVP workflow through the API: alert -> agent -> review -> action -> check."""

import json

import pytest

from app.llm import FakeLLM, LLMError

from .conftest import REVIEWER
from .helpers import canned_output

APPROVE_BLOCK = {"decision": "approve", "reviewer": REVIEWER[0], "reason": "Matches brute force pattern",
                 "action_type": "block_ip", "target": "203.0.113.10"}


def submit(client) -> dict:
    r = client.post("/api/scenarios/a_suspicious_login/submit")
    assert r.status_code == 201, r.text
    return r.json()


def stages(client, case_id) -> list[str]:
    return [a["stage"] for a in client.get(f"/api/cases/{case_id}/audit").json()]


def test_alert_reaches_needs_review_with_a_checked_report(client):
    case = submit(client)
    assert case["status"] == "NEEDS_REVIEW"
    assert case["agent_result"]["proposed_action"]["target"] == "203.0.113.10"
    assert case["evidence_check"]["valid"] is True
    assert [t["status"] for t in case["threat_intel"]] == ["found", "error"]
    assert stages(client, case["case_id"]) == [
        "intake", "log_search", "status", "threat_intel", "agent", "evidence_check", "status"]


def test_approve_runs_simulated_block_and_closes(client):
    case = submit(client)
    r = client.post(f"/api/cases/{case['case_id']}/decision", json=APPROVE_BLOCK, auth=REVIEWER)
    assert r.status_code == 200, r.text
    case = r.json()
    assert case["status"] == "CLOSED"
    assert case["policy"]["allowed"] is True
    assert case["action_result"]["status"] == "succeeded" and case["action_result"]["simulated"] is True
    assert case["post_action_check"]["outcome"] == "effective"
    assert case["post_action_check"]["evidence_event_ids"] == ["E201", "E202"]
    assert stages(client, case["case_id"])[-6:] == [
        "status", "policy", "action", "status", "post_action_check", "status"]


def test_reject_closes_without_any_action(client):
    case = submit(client)
    reject = {**APPROVE_BLOCK, "decision": "reject", "reason": "User confirmed they were travelling"}
    case = client.post(f"/api/cases/{case['case_id']}/decision", json=reject, auth=REVIEWER).json()
    assert case["status"] == "CLOSED"
    assert case["decision"]["decision"] == "reject"
    assert case["action_result"] is None and case["policy"] is None
    assert "action" not in stages(client, case["case_id"])


def test_decision_needs_login(client):
    case = submit(client)
    url = f"/api/cases/{case['case_id']}/decision"
    assert client.post(url, json=APPROVE_BLOCK).status_code == 401
    assert client.post(url, json=APPROVE_BLOCK, auth=(REVIEWER[0], "wrong")).status_code == 401
    assert client.get(f"/api/cases/{case['case_id']}").json()["status"] == "NEEDS_REVIEW"


def test_reviewer_in_body_must_match_login(client):
    case = submit(client)
    body = {**APPROVE_BLOCK, "reviewer": "someone-else"}
    assert client.post(f"/api/cases/{case['case_id']}/decision", json=body, auth=REVIEWER).status_code == 403


@pytest.mark.parametrize("change", [{"target": "203.0.113.99"}, {"action_type": "disable_account", "target": "user01"}])
def test_approval_must_name_the_exact_action_and_target(client, change):
    case = submit(client)
    r = client.post(f"/api/cases/{case['case_id']}/decision", json={**APPROVE_BLOCK, **change}, auth=REVIEWER)
    assert r.status_code == 409
    assert "exact action and target" in r.json()["detail"]


def test_second_decision_is_refused(client):
    case = submit(client)
    url = f"/api/cases/{case['case_id']}/decision"
    assert client.post(url, json=APPROVE_BLOCK, auth=REVIEWER).status_code == 200
    assert client.post(url, json=APPROVE_BLOCK, auth=REVIEWER).status_code == 409


def test_invented_evidence_is_retried_then_blocks_approval(make_client):
    bad = canned_output()
    bad["claims"][0]["evidence_event_ids"].append("E999")
    llm = FakeLLM(lambda system, prompt: json.dumps(bad))
    client = make_client(lambda case: llm)
    case = submit(client)
    assert len(llm.calls) == 2  # one retry with the problems fed back
    assert "E999 does not exist" in llm.calls[1]["prompt"]
    assert case["status"] == "NEEDS_REVIEW" and case["evidence_check"]["valid"] is False
    r = client.post(f"/api/cases/{case['case_id']}/decision", json=APPROVE_BLOCK, auth=REVIEWER)
    assert r.status_code == 409 and "evidence check" in r.json()["detail"]
    reject = {**APPROVE_BLOCK, "decision": "reject", "reason": "Report cites a missing event"}
    assert client.post(f"/api/cases/{case['case_id']}/decision", json=reject, auth=REVIEWER).status_code == 200


def test_retry_fixes_invented_evidence(make_client):
    bad = canned_output()
    bad["claims"][0]["evidence_event_ids"].append("E999")
    llm = FakeLLM([json.dumps(bad), json.dumps(canned_output())])
    case = submit(make_client(lambda case: llm))
    assert case["evidence_check"]["valid"] is True


def test_llm_failure_marks_case_failed_and_can_be_retried(make_client):
    def broken(case):
        raise LLMError("quota exceeded")

    client = make_client(broken)
    case = submit(client)
    assert case["status"] == "FAILED" and "quota exceeded" in case["error"]
    client.app.state.llm_for_case = lambda case: FakeLLM([json.dumps(canned_output())])
    r = client.post(f"/api/cases/{case['case_id']}/analyse")
    assert r.status_code == 200 and r.json()["status"] == "NEEDS_REVIEW" and r.json()["error"] is None


def test_analyse_refused_on_case_under_review(client):
    case = submit(client)
    assert client.post(f"/api/cases/{case['case_id']}/analyse").status_code == 409


def test_unexpected_agent_error_fails_case_instead_of_hanging(make_client):
    def explode(case):
        raise FileNotFoundError("fake_agent_output.json")

    case = submit(make_client(explode))
    assert case["status"] == "FAILED"
    assert "FileNotFoundError" in case["error"]


def test_post_action_check_keeps_copies_of_its_events(client):
    case = submit(client)
    case = client.post(f"/api/cases/{case['case_id']}/decision", json=APPROVE_BLOCK, auth=REVIEWER).json()
    kept = case["post_action_check"]["evidence_events"]
    assert [e["event_id"] for e in kept] == ["E201", "E202"]
    assert kept[0]["source_ip"] == "203.0.113.10"
