"""Day 19: undoing an approved action, and response-time metrics."""

from .conftest import REVIEWER
from .test_lab import ATTACKER, GUESSING, lab, lab_llm  # noqa: F401  (lab is a fixture)
from .test_pipeline import APPROVE_BLOCK, submit

UNDO = {"reviewer": REVIEWER[0], "reason": "False positive: a pen-test the team had booked"}


def stages(client, case_id):
    return [a["stage"] for a in client.get(f"/api/cases/{case_id}/audit").json()]


def test_a_reviewer_can_undo_a_simulated_block(client):
    case = submit(client)
    case = client.post(f"/api/cases/{case['case_id']}/decision", json=APPROVE_BLOCK, auth=REVIEWER).json()
    assert case["status"] == "CLOSED"
    r = client.post(f"/api/cases/{case['case_id']}/rollback", json=UNDO, auth=REVIEWER)
    assert r.status_code == 200, r.text
    undone = r.json()
    assert undone["status"] == "CLOSED"
    assert undone["rollback"]["result"]["status"] == "succeeded" and "Removed firewall rule" in undone["rollback"]["result"]["detail"]
    assert undone["rollback"]["reason"] == UNDO["reason"]
    assert "rollback" in stages(client, case["case_id"])
    # only once
    assert client.post(f"/api/cases/{case['case_id']}/rollback", json=UNDO, auth=REVIEWER).status_code == 409


def test_undo_needs_the_reviewer_and_an_action(client):
    case = submit(client)
    assert client.post(f"/api/cases/{case['case_id']}/rollback", json=UNDO).status_code == 401
    r = client.post(f"/api/cases/{case['case_id']}/rollback", json=UNDO, auth=REVIEWER)
    assert r.status_code == 409 and "no successful action" in r.json()["detail"]
    r = client.post(f"/api/cases/{case['case_id']}/rollback", json={**UNDO, "reviewer": "someone"}, auth=REVIEWER)
    assert r.status_code == 403


def test_actions_that_cannot_be_undone_are_refused(make_client):
    from app.orchestrator.pipeline import DecisionRefused, rollback_case
    from app.schemas import ActionResult, ActionStatus, ActionType
    client = make_client()
    case = submit(client)
    db = client.app.state.db
    for session in db.session():
        from app.db import repository as repo
        c = repo.get_case(session, case["case_id"])
        c = c.model_copy(update={"action_result": ActionResult(
            action_type=ActionType.KILL_PROCESS, target="kworkerd", status=ActionStatus.SUCCEEDED,
            detail="killed", executed_at=c.created_at)})
        try:
            rollback_case(session, c, "reviewer", "test")
            raise AssertionError("should refuse")
        except DecisionRefused as exc:
            assert "cannot be undone" in str(exc)


def test_undo_a_real_lab_block(make_client, lab):  # noqa: F811
    fake = lab(GUESSING)
    client = make_client(lab_llm)
    [case_id] = client.post("/api/lab/detect").json()["new_case_ids"]
    body = {"decision": "approve", "action_type": "block_ip", "target": ATTACKER,
            "reviewer": REVIEWER[0], "reason": "test", "report_version": 1}
    client.post(f"/api/cases/{case_id}/decision", json=body, auth=REVIEWER)
    assert client.get("/api/lab/status").json()["blocked_ips"] == [ATTACKER]
    case = client.post(f"/api/cases/{case_id}/rollback", json=UNDO, auth=REVIEWER).json()
    result = case["rollback"]["result"]
    assert result["status"] == "succeeded" and result["simulated"] is False
    assert ["ct-lab-target", "iptables", "-D", "CT-BLOCK", "-s", ATTACKER, "-j", "DROP"] in fake.commands
    assert client.get("/api/lab/status").json()["blocked_ips"] == []
    assert client.get("/api/metrics").json()["actions_undone"] == 1


def test_metrics_count_cases_and_times(make_client, lab):  # noqa: F811
    lab(GUESSING)
    client = make_client(lab_llm)
    assert client.get("/api/metrics").json()["cases"] == 0
    [case_id] = client.post("/api/lab/detect").json()["new_case_ids"]
    submit(client)  # a scenario case: no detect/contain time (its alert time is made up)
    body = {"decision": "approve", "action_type": "block_ip", "target": ATTACKER,
            "reviewer": REVIEWER[0], "reason": "test", "report_version": 1}
    client.post(f"/api/cases/{case_id}/decision", json=body, auth=REVIEWER)
    m = client.get("/api/metrics").json()
    assert m["cases"] == 2 and m["waiting_for_review"] == 1 and m["by_status"] == {"CLOSED": 1, "NEEDS_REVIEW": 1}
    t = m["times_seconds"]
    assert t["analyse"]["n"] == 2 and t["decide"]["n"] == 1
    assert t["detect"]["n"] == 1 and t["contain"]["n"] == 1 and t["contain"]["median"] >= t["detect"]["median"]
    assert m["decisions"]["approve"] == 1 and m["post_action_checks"]["effective"] == 1


def test_a_wrong_login_gets_no_browser_popup(client):
    """No WWW-Authenticate header: the browser must not show its own login box over the dashboard."""
    case = submit(client)
    body = {**APPROVE_BLOCK, "decision": "request_more_evidence", "reason": "show more"}
    for auth in (None, ("reviewer", "wrong")):
        r = client.post(f"/api/cases/{case['case_id']}/decision", json=body, auth=auth)
        assert r.status_code == 401 and "www-authenticate" not in {k.lower() for k in r.headers}
