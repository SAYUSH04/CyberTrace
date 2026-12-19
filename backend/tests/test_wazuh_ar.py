"""Day 27: approved actions run for real on opted-in laptops through Wazuh active response (Wazuh faked here)."""

import json
from pathlib import Path

import pytest

from app.config import settings
from app.lab import docker
from app.lab.docker import CommandResult

from .conftest import REVIEWER
from .test_lab import lab_llm

ALERTS = Path(__file__).parent / "data" / "wazuh_windows_alerts.json"


class FakeWazuh:
    """The Wazuh API (via docker exec curl) and a laptop running the CyberTrace script."""

    def __init__(self, alerts: Path, script_installed: bool = True, laptop_refuses: bool = False):
        self.alerts, self.script_installed, self.refuses = alerts, script_installed, laptop_refuses
        self.sent: list[dict] = []
        self.disabled: set[str] = set()

    def __call__(self, container, command, timeout=30):
        url = command[-1]
        if url.endswith("/security/user/authenticate?raw=true"):
            assert command[3] == "cybertrace:pw"
            return CommandResult(0, "eyJfake.token")
        if "/agents?name=" in url:
            name = url.split("name=")[1].split("&")[0]
            items = [{"id": "002", "name": name, "status": "active"}] if name == "shibin-laptop" else []
            return CommandResult(0, json.dumps({"data": {"affected_items": items}}))
        if "/active-response?agents_list=" in url:
            body = json.loads(command[command.index("-d") + 1])
            self.sent.append(body)
            if self.script_installed:
                self._laptop(body["alert"]["data"])
            return CommandResult(0, json.dumps({"data": {"total_affected_items": 1}, "message": "AR command was sent"}))
        raise AssertionError(f"unexpected command {command}")

    def _laptop(self, d):
        verb, target, nonce = d["cybertrace_action"], d["cybertrace_target"], d["cybertrace_nonce"]
        if self.refuses:
            rule, text = "100201", f"CyberTrace {nonce} {verb} failed: refusing: {target} is an administrator"
        else:
            (self.disabled.add if verb == "disable_account" else self.disabled.discard)(target)
            state = "disabled" if target in self.disabled else "enabled"
            rule, text = "100200", f"CyberTrace {nonce} {verb} done: account {target} is now {state}"
        alert = {"timestamp": "2026-12-19T10:06:00.000+0000", "id": f"9{len(self.sent)}", "agent": {"name": "shibin-laptop"},
                 "rule": {"id": rule, "level": 5, "description": "CyberTrace report", "groups": ["windows", "cybertrace"]},
                 "data": {"win": {"system": {"providerName": "CyberTrace", "eventID": "1000" if rule == "100200" else "1001",
                                             "computer": "SHIBIN-LAPTOP", "message": f'"{text}"'}, "eventdata": {}}}}
        with self.alerts.open("a") as f:
            f.write(json.dumps(alert) + "\n")


@pytest.fixture
def wazuh(monkeypatch, tmp_path):
    alerts = tmp_path / "alerts.json"
    alerts.write_text(ALERTS.read_text())
    monkeypatch.setattr(settings, "wazuh_alerts_file", str(alerts))
    monkeypatch.setattr(settings, "wazuh_api_user", "cybertrace")
    monkeypatch.setattr(settings, "wazuh_api_password", "pw")
    monkeypatch.setattr(settings, "wazuh_ar_verify_seconds", 0.0)

    def make(**kw) -> FakeWazuh:
        fake = FakeWazuh(alerts, **kw)
        monkeypatch.setattr(docker, "RUNNER", fake)
        return fake
    return make


def _approve(client, host="shibin-laptop"):
    ids = client.post("/api/wazuh/sync").json()["new_case_ids"]
    case = next(c for c in (client.get(f"/api/cases/{i}").json() for i in ids) if c["alert"]["host"] == host)
    p = case["agent_result"]["proposed_action"]
    body = {"decision": "approve", "action_type": p["action_type"], "target": p["target"], "reviewer": REVIEWER[0],
            "reason": "unexpected admin", "report_version": case["report_version"]}
    return client.post(f"/api/cases/{case['case_id']}/decision", json=body, auth=REVIEWER).json()


def test_opted_in_laptop_runs_the_action_and_confirms_it(make_client, wazuh, monkeypatch):
    fake = wazuh()
    monkeypatch.setattr(settings, "wazuh_ar_hosts", "Shibin-Laptop, other-laptop")
    case = _approve(make_client(lab_llm))
    assert fake.disabled == {"support_tmp"}
    [sent] = fake.sent
    assert sent["command"] == "!cybertrace-ar.cmd"
    assert sent["alert"]["data"] == {"cybertrace_action": "disable_account", "cybertrace_target": "support_tmp",
                                     "cybertrace_nonce": f"{case['case_id']}:disable_account"}
    r = case["action_result"]
    assert r["status"] == "succeeded" and r["simulated"] is False and r["executed_on"] == "shibin-laptop"
    assert case["post_action_check"]["outcome"] == "effective" and "now disabled" in case["post_action_check"]["explanation"]
    assert case["status"] == "CLOSED"


def test_undo_on_the_laptop(make_client, wazuh, monkeypatch):
    fake = wazuh()
    monkeypatch.setattr(settings, "wazuh_ar_hosts", "shibin-laptop")
    client = make_client(lab_llm)
    case = _approve(client)
    r = client.post(f"/api/cases/{case['case_id']}/rollback", json={"reviewer": REVIEWER[0], "reason": "IT made it"},
                    auth=REVIEWER).json()
    assert r["rollback"]["result"]["status"] == "succeeded" and fake.sent[-1]["alert"]["data"]["cybertrace_action"] == "enable_account"
    assert fake.disabled == set()


def test_refusal_or_no_script_escalates(make_client, wazuh, monkeypatch):
    monkeypatch.setattr(settings, "wazuh_ar_hosts", "shibin-laptop")
    wazuh(laptop_refuses=True)
    case = _approve(make_client(lab_llm))
    assert case["status"] == "ESCALATED" and case["post_action_check"]["outcome"] == "not_effective"
    wazuh(script_installed=False)
    case = _approve(make_client(lab_llm))
    assert case["status"] == "ESCALATED" and case["post_action_check"]["outcome"] == "inconclusive"
    assert "script installed" in case["post_action_check"]["explanation"]


def test_laptops_not_opted_in_still_only_get_recommendations(make_client, wazuh, monkeypatch):
    fake = wazuh()
    monkeypatch.setattr(settings, "wazuh_ar_hosts", "")
    case = _approve(make_client(lab_llm))
    assert case["action_result"]["status"] == "recommended" and fake.sent == []
