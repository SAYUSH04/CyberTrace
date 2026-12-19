"""Day 24: Windows events from Wazuh agents on team laptops; actions on real machines are only recommended.

tests/data/wazuh_windows_alerts.json is modelled on Wazuh 4.14 Windows alerts (eventchannel decoder,
rules 60122/60204/60109/60154/62123); the laptops' names and the attacker IP are made up.
"""

from pathlib import Path

import pytest

from app.agents.single.agent import AgentInput, build_prompt
from app.config import settings
from app.evidence import check_evidence
from app.integrations.wazuh import alerts_for_cases, parse_alerts, to_event
from app.lab.analyst import lab_report
from app.response.actions import recommend_on_real_host
from app.schemas import ActionType, AgentResult, ProposedAction

from .conftest import REVIEWER
from .test_lab import lab, lab_llm  # noqa: F401  (lab is a fixture)

ALERTS = Path(__file__).parent / "data" / "wazuh_windows_alerts.json"


def events():
    return sorted((to_event(n, a) for n, a in parse_alerts(ALERTS.read_text())), key=lambda e: e.timestamp)


def test_windows_events_are_typed_with_user_host_and_ip():
    evs = {e.event_id: e for e in events()}
    assert len(evs) == 10  # the rootcheck housekeeping alert is skipped
    fail = evs["E30001"]
    assert (fail.event_type, fail.principal, fail.asset_id, fail.source_ip) == (
        "failed_login", "sneha", "sneha-laptop", "203.0.113.50")
    assert fail.raw["os"] == "windows" and fail.raw["windows_event_id"] == "4625"
    assert (evs["E30008"].event_type, evs["E30008"].principal) == ("user_created", "support_tmp")
    admin = evs["E30009"]
    assert (admin.event_type, admin.principal) == ("admin_group_member_added", "support_tmp")
    assert "Administrators" in admin.message
    malware = evs["E30010"]
    assert malware.event_type == "malware_detected" and malware.file_path == r"C:\Users\sadaf\Downloads\invoice.exe"
    assert "Wacatac" in malware.message


def test_one_case_per_laptop_problem():
    alerts = {a.host: a for a in alerts_for_cases(events())}
    assert set(alerts) == {"sneha-laptop", "shibin-laptop", "sadaf-laptop"}
    assert alerts["sneha-laptop"].source_ip == "203.0.113.50" and alerts["sneha-laptop"].raw["kind"] == "failed_login"
    admin = alerts["shibin-laptop"]
    assert admin.raw["kind"] == "admin_group_member_added" and admin.user == "support_tmp"
    assert admin.raw["matched_events"] == ["E30008", "E30009"]
    # a new user (level 8) and Defender open cases even with a high WAZUH_MIN_LEVEL
    assert alerts["sadaf-laptop"].raw["kind"] == "malware_detected"


def test_min_level_still_filters_ordinary_windows_noise(monkeypatch):
    monkeypatch.setattr(settings, "wazuh_min_level", 15)
    assert {a.host for a in alerts_for_cases(events())} == {"shibin-laptop", "sadaf-laptop"}


@pytest.mark.parametrize("host,action,target", [
    ("sneha-laptop", "block_ip", "203.0.113.50"),
    ("shibin-laptop", "disable_account", "support_tmp"),
    ("sadaf-laptop", "quarantine_file", r"C:\Users\sadaf\Downloads\invoice.exe"),
])
def test_offline_reports_for_windows_cases_pass_the_evidence_check(host, action, target):
    evs = events()
    alert = next(a for a in alerts_for_cases(evs) if a.host == host)
    result = AgentResult.model_validate_json(lab_report(build_prompt(AgentInput(alert=alert, events=evs, threat_intel=[]))))
    check = check_evidence(result, alert, evs, [], {})
    assert check.valid, check.problems
    assert (result.proposed_action.action_type.value, result.proposed_action.target) == (action, target)
    assert "SSH" not in result.model_dump_json()


def test_real_machine_commands_are_recommended_never_run():
    action = ProposedAction(action_type=ActionType.BLOCK_IP, target="203.0.113.50", reason="r", expected_benefit="b",
                            possible_impact="i", reversible=True)
    win = recommend_on_real_host(action, "sneha-laptop", "windows")
    assert win.status.value == "recommended" and win.simulated
    assert any("New-NetFirewallRule" in c and "203.0.113.50" in c for c in win.commands)
    assert "Not run" in win.detail and "PowerShell" in win.detail
    assert "iptables" in recommend_on_real_host(action, "dev-box", "linux").commands[0]


def test_approving_a_laptop_case_changes_nothing_and_escalates(make_client, lab, monkeypatch):  # noqa: F811
    fake = lab("", found_password=False)
    monkeypatch.setattr(settings, "wazuh_alerts_file", str(ALERTS))
    client = make_client(lab_llm)
    ids = client.post("/api/wazuh/sync").json()["new_case_ids"]
    cases = [client.get(f"/api/cases/{i}").json() for i in ids]
    case = next(c for c in cases if c["alert"]["host"] == "shibin-laptop")
    assert case["status"] == "NEEDS_REVIEW"
    body = {"decision": "approve", "action_type": "disable_account", "target": "support_tmp", "reviewer": REVIEWER[0],
            "reason": "nobody asked for this admin", "report_version": case["report_version"]}
    case = client.post(f"/api/cases/{case['case_id']}/decision", json=body, auth=REVIEWER).json()
    assert case["status"] == "ESCALATED" and case["action_result"]["status"] == "recommended"
    assert case["action_result"]["commands"] == ['Disable-LocalUser -Name "support_tmp"',
                                                 "quser   # then: logoff <session id> for any session of support_tmp"]
    assert case["post_action_check"] is None
    assert not fake.locked and not fake.commands  # nothing ran anywhere
    r = client.post(f"/api/cases/{case['case_id']}/rollback", json={"reviewer": REVIEWER[0], "reason": "x"},
                    auth=REVIEWER)
    assert r.status_code >= 400  # nothing to undo
