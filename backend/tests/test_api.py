def test_health(client):
    assert client.get("/api/health").json()["status"] == "ok"


def test_submit_alert_creates_case_with_related_events(client, scenario_a_alert):
    r = client.post("/api/alerts?analyse=false", json=scenario_a_alert)
    assert r.status_code == 201, r.text
    case = r.json()
    assert case["case_id"].startswith("CASE-")
    assert case["status"] == "RECEIVED"
    assert case["log_source"] == "a_suspicious_login"
    assert "E106" in case["related_event_ids"]

    listed = client.get("/api/cases").json()
    assert [c["case_id"] for c in listed] == [case["case_id"]]
    assert listed[0]["related_events"] == len(case["related_event_ids"])

    fetched = client.get(f"/api/cases/{case['case_id']}").json()
    assert fetched == case

    events = client.get(f"/api/cases/{case['case_id']}/events").json()
    assert [e["event_id"] for e in events] == case["related_event_ids"]

    audit = client.get(f"/api/cases/{case['case_id']}/audit").json()
    assert [a["stage"] for a in audit] == ["intake", "log_search"]


def test_scenario_shortcut(client):
    assert "a_suspicious_login" in client.get("/api/scenarios").json()
    r = client.post("/api/scenarios/a_suspicious_login/submit")
    assert r.status_code == 201


def test_bad_alerts_are_rejected(client, scenario_a_alert):
    no_tz = {**scenario_a_alert, "timestamp": "2026-12-01T02:15:30"}
    assert client.post("/api/alerts", json=no_tz).status_code == 422
    bad_ip = {**scenario_a_alert, "source_ip": "not-an-ip"}
    assert client.post("/api/alerts", json=bad_ip).status_code == 422
    extra = {**scenario_a_alert, "unexpected": 1}
    assert client.post("/api/alerts", json=extra).status_code == 422


def test_unknown_scenario_and_case(client, scenario_a_alert):
    assert client.post("/api/alerts?scenario=nope", json=scenario_a_alert).status_code == 404
    assert client.get("/api/cases/CASE-NOPE").status_code == 404


def test_status_filter(client):
    client.post("/api/scenarios/a_suspicious_login/submit?analyse=false")
    assert len(client.get("/api/cases?status=RECEIVED").json()) == 1
    assert client.get("/api/cases?status=CLOSED").json() == []
