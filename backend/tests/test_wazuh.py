"""Day 17: Wazuh SIEM alerts (recorded from the lab's real Wazuh 4.14 manager) -> events, cases, real lab actions."""

from pathlib import Path

import pytest

from app.agents.single.agent import AgentInput, build_prompt
from app.config import settings
from app.evidence import check_evidence
from app.integrations.wazuh import alerts_for_cases, parse_alerts, to_event, wazuh_events
from app.lab.analyst import lab_report
from app.schemas import AgentResult

from .conftest import REVIEWER
from .test_lab import lab, lab_llm  # noqa: F401  (lab is a fixture)

ALERTS = Path(__file__).parent / "data" / "wazuh_alerts.json"
LAB_AUTH = (Path(__file__).parent / "data" / "lab_auth_success.log").read_text()


@pytest.fixture
def wazuh_file(monkeypatch):
    monkeypatch.setattr(settings, "wazuh_alerts_file", str(ALERTS))


def events():
    return sorted((to_event(n, a) for n, a in parse_alerts(ALERTS.read_text())), key=lambda e: e.timestamp)


def test_housekeeping_alerts_are_skipped_and_ssh_lines_are_typed():
    evs = events()
    assert all("ossec" not in e.raw["groups"] for e in evs)
    types = [e.event_type for e in evs]
    assert types.count("failed_login") == 10 and types.count("successful_login") == 1
    success = next(e for e in evs if e.event_type == "successful_login")
    assert success.raw["rule_id"] == "40112" and success.raw["level"] == 12
    assert success.principal == "alice" and success.asset_id == "lab-server-01" and success.source_ip == "198.51.100.66"
    assert "Wazuh rule 40112" in success.message and success.timestamp.tzinfo is not None


def test_one_case_per_attack_from_the_strongest_alert():
    [alert] = alerts_for_cases(events())
    assert alert.rule_name.startswith("Wazuh 40112") and alert.severity.value == "high"
    assert alert.source == "wazuh" and alert.user == "alice" and alert.source_ip == "198.51.100.66"
    assert set(alert.raw["wazuh_rules"]) == {"5551", "5763", "40112"}
    assert "T1110" in alert.raw["wazuh_mitre"]


def test_min_level_controls_which_alerts_open_cases(monkeypatch):
    monkeypatch.setattr(settings, "wazuh_min_level", 13)
    assert alerts_for_cases(events()) == []


def test_offline_report_on_wazuh_events_passes_the_evidence_check():
    evs = events()
    [alert] = alerts_for_cases(evs)
    result = AgentResult.model_validate_json(lab_report(build_prompt(AgentInput(alert=alert, events=evs, threat_intel=[]))))
    check = check_evidence(result, alert, evs, [], {})
    assert check.valid, check.problems
    assert (result.proposed_action.action_type.value, result.proposed_action.target) == ("disable_account", "alice")


def test_reading_from_a_file(wazuh_file):
    assert len(wazuh_events()) == len(events())


def test_sync_opens_a_case_and_approval_changes_the_lab(make_client, lab, wazuh_file):  # noqa: F811
    fake = lab(LAB_AUTH, found_password=True)
    client = make_client(lab_llm)
    assert client.get("/api/wazuh/status").json()["high_level_alerts"] == 3
    r = client.post("/api/wazuh/sync").json()
    [case_id] = r["new_case_ids"]
    assert client.post("/api/wazuh/sync").json()["already_open"]  # no second case for the same alerts
    case = client.get(f"/api/cases/{case_id}").json()
    assert case["log_source"] == "wazuh" and case["status"] == "NEEDS_REVIEW"
    assert {"T1110.001", "T1078"} <= {t["technique_id"] for t in case["attack_techniques"]}
    body = {"decision": "approve", "action_type": "disable_account", "target": "alice", "reviewer": REVIEWER[0],
            "reason": "Wazuh 40112", "report_version": case["report_version"]}
    case = client.post(f"/api/cases/{case_id}/decision", json=body, auth=REVIEWER).json()
    assert case["action_result"]["simulated"] is False and "alice" in fake.locked
    assert case["post_action_check"]["outcome"] == "effective"


def test_wazuh_down_is_503_and_status_says_so(make_client, monkeypatch):
    monkeypatch.setattr(settings, "wazuh_alerts_file", "/nonexistent/alerts.json")
    client = make_client(lab_llm)
    assert client.post("/api/wazuh/sync").status_code == 503
    assert client.get("/api/wazuh/status").json()["running"] is False
