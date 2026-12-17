"""Day 18: live updates, background analysis and the monitor (no Docker: sources are faked)."""

import asyncio
import time

from app.realtime import bus
from app.realtime.monitor import Monitor
from app.realtime.sources import Source
from app.scenarios import load_scenario

from .conftest import REVIEWER
from .test_lab import FakeLab, lab, lab_llm  # noqa: F401  (lab is a fixture)
from .test_lab_programs import AUTH, MINER, SENSOR


def wait_for(fn, seconds=10.0):
    end = time.time() + seconds
    while time.time() < end:
        value = fn()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError("timed out")


def test_bus_delivers_published_events_to_subscribers():
    async def go():
        queue = bus.subscribe()
        try:
            bus.publish("case", case_id="X", status="RECEIVED")
            return await asyncio.wait_for(queue.get(), 2)
        finally:
            bus.unsubscribe(queue)
    event = asyncio.run(go())
    assert event["type"] == "case" and event["case_id"] == "X" and event["seq"] >= 1


def test_case_changes_are_published(client):
    seen = []
    original = bus.publish

    def spy(kind, **data):
        seen.append((kind, data.get("status")))
        return original(kind, **data)
    bus.publish = spy
    try:
        client.post("/api/scenarios/a_suspicious_login/submit")
    finally:
        bus.publish = original
    statuses = [s for k, s in seen if k == "case"]
    assert statuses[0] == "RECEIVED" and statuses[-1] == "NEEDS_REVIEW" and "ANALYSING" in statuses


def test_wait_false_returns_at_once_and_the_worker_finishes(client):
    r = client.post("/api/scenarios/a_suspicious_login/submit?wait=false")
    assert r.status_code == 201 and r.json()["status"] == "RECEIVED"
    case_id = r.json()["case_id"]
    done = wait_for(lambda: (c := client.get(f"/api/cases/{case_id}").json())["status"] == "NEEDS_REVIEW" and c)
    assert done["evidence_check"]["valid"]


def test_webhook_alert_with_wait_false(client):
    alert = load_scenario("a_suspicious_login").alert.model_dump(mode="json")
    r = client.post("/api/alerts?wait=false", json=alert)
    assert r.json()["status"] == "RECEIVED"
    wait_for(lambda: client.get(f"/api/cases/{r.json()['case_id']}").json()["status"] == "NEEDS_REVIEW")


def test_monitor_opens_and_analyses_cases_from_the_lab_by_itself(make_client, lab):  # noqa: F811
    lab(AUTH, sensor=SENSOR, running={"kworkerd": MINER})
    client = make_client(lab_llm)
    opened = client.post("/api/monitor/check-now").json()["new_case_ids"]
    assert len(opened) == 2  # SSH brute force + the miner
    for case_id in opened:
        wait_for(lambda cid=case_id: client.get(f"/api/cases/{cid}").json()["status"] == "NEEDS_REVIEW")
    status = client.get("/api/monitor").json()
    assert status["sources"]["lab"]["available"] is True and status["sources"]["lab"]["new_cases"] == 2
    assert status["sources"]["wazuh"]["available"] is False  # not running here: skipped, not an error
    # the next round finds nothing new
    assert client.post("/api/monitor/check-now").json()["new_case_ids"] == []


def test_monitor_thread_runs_on_its_own(make_client):
    calls = []

    def read():
        calls.append(1)
        return 0, []
    client = make_client()
    app = client.app
    app.state.monitor = Monitor(app.state.db, app.state.worker, sources=[Source("lab", read)], interval=0.05)
    app.state.monitor.start()
    try:
        wait_for(lambda: len(calls) >= 3)
        assert client.get("/api/monitor").json()["running"] is True
    finally:
        app.state.monitor.stop()
    assert app.state.monitor.running is False


def test_monitor_start_and_stop_need_the_reviewer(client):
    assert client.post("/api/monitor/start").status_code == 401
    assert client.post("/api/monitor/stop").status_code == 401


def test_a_broken_source_does_not_stop_the_others(make_client):
    from app.lab.authlog import parse_auth_log
    from app.lab.detect import detect_all
    alerts = detect_all(parse_auth_log(AUTH))

    def broken():
        raise RuntimeError("source down")
    client = make_client(lab_llm)
    app = client.app
    m = Monitor(app.state.db, app.state.worker, sources=[Source("wazuh", broken), Source("lab", lambda: (1, alerts))])
    assert len(m.run_once()) == 1
    assert m.status["sources"]["wazuh"]["available"] is False


def _growing_ssh_alert():
    """The same SSH attack seen twice: first part-way through, then with more events."""
    from app.lab.authlog import parse_auth_log
    from app.lab.detect import detect_all
    full = next(a for a in detect_all(parse_auth_log(AUTH)) if a.alert_id.startswith("LAB-SSH"))
    events = full.raw["matched_events"]
    early = full.model_copy(update={"raw": {**full.raw, "matched_events": events[:-1]}})
    return early, full


def test_new_activity_on_an_undecided_case_updates_it_and_analyses_again(make_client, lab, monkeypatch):  # noqa: F811
    from app.config import settings
    monkeypatch.setattr(settings, "monitor_reanalyse_seconds", 0)
    lab(AUTH)
    early, full = _growing_ssh_alert()
    feed = [early]
    client = make_client(lab_llm)
    app = client.app
    m = Monitor(app.state.db, app.state.worker, sources=[Source("lab", lambda: (1, list(feed)))])
    [case_id] = m.run_once()
    wait_for(lambda: client.get(f"/api/cases/{case_id}").json()["status"] == "NEEDS_REVIEW")
    assert m.run_once() == []  # nothing new
    feed[:] = [full]
    assert m.run_once() == [case_id]  # the same case, not a duplicate
    case = wait_for(lambda: (c := client.get(f"/api/cases/{case_id}").json())["status"] == "NEEDS_REVIEW"
                    and c["report_version"] == 2 and c)
    assert len(case["report_history"]) == 1
    assert "new activity" in case["report_history"][0]["replaced_because"]
    assert len(client.get("/api/cases").json()) == 1
    # a decision on the out-of-date report is refused
    body = {"decision": "approve", "action_type": "block_ip", "target": "198.51.100.66", "reviewer": REVIEWER[0], "reason": "old", "report_version": 1}
    assert client.post(f"/api/cases/{case_id}/decision", json=body, auth=REVIEWER).status_code == 409


def test_new_activity_after_a_decision_opens_a_follow_up_case(make_client, lab):  # noqa: F811
    lab(AUTH)
    early, full = _growing_ssh_alert()
    feed = [early]
    client = make_client(lab_llm)
    app = client.app
    m = Monitor(app.state.db, app.state.worker, sources=[Source("lab", lambda: (1, list(feed)))])
    [case_id] = m.run_once()
    wait_for(lambda: client.get(f"/api/cases/{case_id}").json()["status"] == "NEEDS_REVIEW")
    body = {"decision": "reject", "action_type": "block_ip", "target": "198.51.100.66", "reviewer": REVIEWER[0], "reason": "test", "report_version": 1}
    assert client.post(f"/api/cases/{case_id}/decision", json=body, auth=REVIEWER).status_code == 200
    feed[:] = [full]
    [follow_up] = m.run_once()
    assert follow_up != case_id
    assert client.get(f"/api/cases/{follow_up}").json()["alert"]["alert_id"].startswith(full.alert_id + "+")
    assert m.run_once() == []  # and only once


def test_more_of_the_same_waits_but_a_new_rule_reanalyses_at_once(make_client, lab):  # noqa: F811
    lab(AUTH)
    early, full = _growing_ssh_alert()
    feed = [early]
    client = make_client(lab_llm)
    app = client.app
    m = Monitor(app.state.db, app.state.worker, sources=[Source("lab", lambda: (1, list(feed)))])
    [case_id] = m.run_once()
    wait_for(lambda: client.get(f"/api/cases/{case_id}").json()["status"] == "NEEDS_REVIEW")
    feed[:] = [full]  # one more failed guess: the report is seconds old, so no new LLM call yet
    assert m.run_once() == []
    feed[:] = [full.model_copy(update={"rule_name": full.rule_name + " (escalated)"})]
    assert m.run_once() == [case_id]  # the attack changed: analysed again straight away
