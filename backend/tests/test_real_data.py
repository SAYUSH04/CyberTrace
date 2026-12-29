"""Day 28: real data. The event store, this computer's logs, live mode, evidence selection, history, code fixes."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.agents.single.agent import AgentInput, build_prompt
from app.config import settings
from app.db import live_events
from app.db import repository as repo
from app.evidence import check_evidence
from app.evidence.repair import repair_report, tidy_report
from app.evidence.select import select_events
from app.host import collect, linux, windows
from app.host.detect import detect
from app.llm import FakeLLM
from app.orchestrator.llm_provider import default_llm_for_case
from app.orchestrator.pipeline import decide_case
from app.origin import HOST_SOURCE, WAZUH_SOURCE, WEBHOOK_SOURCE
from app.realtime.monitor import Monitor
from app.realtime.sources import Source, collect_wazuh
from app.response.policy import check_policy
from app.schemas import (
    ActionType,
    AgentResult,
    AlertIn,
    DecisionIn,
    IntelStatus,
    NormalisedEvent,
    ProposedAction,
    Severity,
)
from app.tools.log_search import SearchQuery, search_logs
from app.tools.threat_intel import lookup_indicators

from .conftest import REVIEWER
from .test_lab import lab_llm
from .test_realtime import wait_for

T0 = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
WINDOWS_ALERTS = (Path(__file__).parent / "data" / "wazuh_windows_alerts.json").read_text()


def win(event_id, minute=0.0, record=1, query="accounts", **data):
    return {"query": query, "id": event_id, "record": str(record), "computer": "ASHA-PC.home",
            "time": (T0 + timedelta(minutes=minute)).isoformat(), "data": data}


def ok(*names):
    return [{"query": n, "ok": True, "count": 0} for n in names]


ALL_OK = ok("accounts", "logons", "defender", "services")


@pytest.fixture
def powershell(monkeypatch):
    """Answer for the PowerShell script: a list of records, replaceable between checks."""
    records, scripts = [*ALL_OK], []

    def fake(script, timeout=60):
        scripts.append(script)
        return "\r\n".join(json.dumps(r) for r in records)
    monkeypatch.setattr(windows, "run_powershell", fake)
    monkeypatch.setattr(settings, "host_monitor", "windows")
    monkeypatch.setattr(settings, "host_interval_seconds", 0)
    fake.records, fake.scripts = records, scripts
    return fake


def session_of(client):
    return next(client.app.state.db.session())


def event(n, minute=0.0, kind="failed_login", outcome="failure", user="asha", ip="45.9.148.1", host="ASHA-PC"):
    return NormalisedEvent(event_id=f"E{n}", timestamp=T0 + timedelta(minutes=minute), source="s", event_type=kind,
                           outcome=outcome, principal=user, asset_id=host, source_ip=ip, message=f"{kind} {user} {ip}")


# ---------- this computer: Windows ----------

def test_windows_events_become_common_events():
    e = windows.to_event(win("4625", TargetUserName="asha", IpAddress="::ffff:45.9.148.1", LogonType="3", Status="0xc000006d"))
    assert (e.event_type, e.outcome.value, e.principal, e.asset_id, e.source_ip) == (
        "failed_login", "failure", "asha", "ASHA-PC", "45.9.148.1")
    local = windows.to_event(win("4625", TargetUserName="asha", IpAddress="127.0.0.1", LogonType="2"))
    assert local.source_ip is None and "at the keyboard" in local.message
    # Windows' own logons are background noise, but a failed one with no usable name is kept
    for name in ("DWM-1", "UMFD-0", "SYSTEM", "ASHA-PC$"):
        assert windows.to_event(win("4624", TargetUserName=name, LogonType="2")) is None
    assert windows.to_event(win("4625", TargetUserName="-", IpAddress="45.9.148.1", LogonType="3")).principal is None


def test_admin_group_is_recognised_in_any_language_and_by_sid():
    e = windows.to_event(win("4732", TargetUserName="Administratoren", TargetSid="S-1-5-32-544",
                             MemberSid="S-1-5-21-1", MemberAccount="ASHA-PC\\helper", SubjectUserName="asha"))
    assert (e.event_type, e.principal) == ("admin_group_member_added", "helper")
    plain = windows.to_event(win("4732", TargetUserName="Users", TargetSid="S-1-5-32-545", MemberSid="S-1-5-21-1"))
    assert (plain.event_type, plain.principal) == ("group_member_added", "S-1-5-21-1")


def test_defender_detection_keeps_the_real_path():
    e = windows.to_event(win("1116", query="defender", **{
        "Threat Name": "Virus:DOS/EICAR_Test_File", "Detection User": "ASHA-PC\\asha",
        "Path": r"file:_C:\Users\asha\Downloads\eicar.com; webfile:_C:\x|https://a.b"}))
    assert (e.event_type, e.principal, e.file_path) == ("malware_detected", "asha", r"C:\Users\asha\Downloads\eicar.com")


def test_no_permission_is_unavailable_never_empty(powershell):
    powershell.records[0] = {"query": "accounts", "ok": False, "error": "UnauthorizedAccessException: denied"}
    assert collect.read_new() == []
    assert "Event Log Readers" in collect.unavailable()["Windows Security log"]
    powershell.records[:] = ALL_OK[:2]  # PowerShell stopped half-way
    collect.read_new()
    assert set(collect.unavailable()) == {"Windows Windows Defender log", "Windows System log"}


def test_each_check_continues_where_the_last_one_stopped(powershell):
    now = datetime.now(UTC)
    powershell.records.append({**win("4625", TargetUserName="asha", LogonType="2"), "time": now.isoformat()})
    assert len(collect.read_new()) == 1
    collect.read_new()
    expected = (now - collect.OVERLAP).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    assert expected in powershell.scripts[1] and expected not in powershell.scripts[0]


def test_host_monitor_is_off_unless_asked(monkeypatch):
    monkeypatch.setattr(settings, "host_monitor", "off")
    with pytest.raises(collect.HostMonitorOff, match="HOST_MONITOR=auto"):
        collect.read_new()


# ---------- this computer: Linux ----------

AUTH = """\
2026-12-24T10:00:01.000001+00:00 box sshd[9]: Failed password for asha from 45.9.148.1 port 5 ssh2
2026-12-24T10:00:02.000001+00:00 box sudo: pam_unix(sudo:auth): authentication failure; logname= uid=1000 euid=0 tty=/dev/pts/0 ruser=asha rhost=  user=asha
2026-12-24T10:00:03.000001+00:00 box sudo:     asha : TTY=pts/0 ; PWD=/home/asha ; USER=root ; COMMAND=/usr/bin/mysql -psecret123
2026-12-24T10:00:04.000001+00:00 box useradd[12]: new user: name=helper, UID=1001, GID=1001, home=/home/helper, shell=/bin/sh, from=/dev/pts/1
2026-12-24T10:00:05.000001+00:00 box usermod[13]: add 'helper' to group 'sudo'
2026-12-24T10:00:06.000001+00:00 box CRON[14]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
"""


def test_linux_log_lines_are_typed_and_command_arguments_are_dropped():
    evs = [e for _, e in linux.parse_auth_log(AUTH, T0 - timedelta(hours=1))]
    assert [(e.event_type, e.principal) for e in evs] == [
        ("failed_login", "asha"), ("failed_login", "asha"), ("privileged_command", "asha"), ("user_created", "helper"),
        ("admin_group_member_added", "helper")]
    assert "secret123" not in json.dumps([e.model_dump(mode="json") for e in evs])
    assert "/usr/bin/mysql" in evs[2].message


def test_old_syslog_dates_get_the_right_year():
    january = datetime(2027, 1, 2, tzinfo=UTC)
    [(_, e)] = linux.parse_auth_log("Dec 31 23:00:00 box useradd[1]: new user: name=x, UID=1", T0, january)
    assert e.timestamp.year == 2026


# ---------- detection ----------

def test_host_rules():
    guess = [event(i, i / 10) for i in range(6)]
    [a] = detect(guess)
    assert (a.rule_name, a.severity, a.source_ip) == ("Password guessing", Severity.MEDIUM, "45.9.148.1")
    [a] = detect([*guess, event(9, 1, "successful_login", "success")])
    assert a.severity == Severity.HIGH and a.raw["matched_events"][-1] == "E9"
    # mistyping your own password at the keyboard is not an attack
    own = [event(i, i / 10, ip=None) for i in range(5)]
    [a] = detect([*own, event(9, 1, "successful_login", "success", ip=None)])
    assert a.severity == Severity.LOW
    assert detect(own[:4]) == []
    # a new account that becomes administrator is one case, about the stronger event
    [a] = detect([event(1, 0, "user_created", "success", "helper", None),
                  event(2, 1, "admin_group_member_added", "success", "helper", None)])
    assert a.raw["kind"] == "admin_group_member_added" and a.raw["matched_events"] == ["E1", "E2"]


# ---------- the event store ----------

def test_events_keep_one_id_and_are_never_stored_twice(client):
    s = session_of(client)
    pairs = [("a", event(1)), ("b", event(2, 1))]
    assert live_events.add_events(s, HOST_SOURCE, pairs) == 2
    assert live_events.add_events(s, HOST_SOURCE, [*pairs, ("c", event(3, 2))]) == 1
    evs, cut = live_events.window(s, HOST_SOURCE)
    assert [e.event_id for e in evs] == ["E1000001", "E1000002", "E1000003"] and cut is None
    found = search_logs(WEBHOOK_SOURCE, SearchQuery(ips=["45.9.148.1"], start=T0, end=T0 + timedelta(minutes=1)), s)
    assert len(found.events) == 2


def test_wazuh_reads_only_new_lines_and_survives_midnight(client, tmp_path, monkeypatch):
    lines = WINDOWS_ALERTS.splitlines(keepends=True)
    f = tmp_path / "alerts.json"
    f.write_text("".join(lines[:6]) + lines[6][:40])  # the last line is still being written
    monkeypatch.setattr(settings, "wazuh_alerts_file", str(f))
    s = session_of(client)
    assert collect_wazuh(s)[0] == 6
    f.write_text("".join(lines[:7]))
    count, [alert] = collect_wazuh(s)
    assert count == 7
    f.rename(tmp_path / "old.json")  # Wazuh starts a new file at midnight
    f.write_text("".join(lines[7:]))
    count, alerts = collect_wazuh(s)
    assert count == 10 and alert.alert_id in {a.alert_id for a in alerts}  # the evening's attack is still known
    again = next(a for a in alerts if a.alert_id == alert.alert_id)
    assert again.raw["matched_events"] == alert.raw["matched_events"]


def test_group_member_known_only_by_sid_gets_its_name(client, tmp_path, monkeypatch):
    lines = [json.loads(x) for x in WINDOWS_ALERTS.splitlines()]
    created = next(x for x in lines if x["data"].get("win", {}).get("system", {}).get("eventID") == "4720")
    added = next(x for x in lines if x["data"].get("win", {}).get("system", {}).get("eventID") == "4732")
    created["data"]["win"]["eventdata"]["targetSid"] = "S-1-5-21-7-1005"
    added["data"]["win"]["eventdata"] |= {"memberName": "-", "memberSid": "S-1-5-21-7-1005"}  # as real Windows logs it
    f = tmp_path / "alerts.json"
    f.write_text(json.dumps(created) + "\n" + json.dumps(added) + "\n")
    monkeypatch.setattr(settings, "wazuh_alerts_file", str(f))
    [alert] = collect_wazuh(session_of(client))[1]
    assert alert.user == "support_tmp" and alert.raw["kind"] == "admin_group_member_added"


# ---------- which events the agent reads ----------

def _flood():
    events = [event(i, i / 60) for i in range(1, 1501)]
    events += [event(2000, 26, "successful_login", "success"), event(2001, -600, "successful_login", "success", ip="10.0.0.5")]
    events.sort(key=lambda e: e.timestamp)
    alert = AlertIn(alert_id="A", source="s", rule_name="r", description="d", timestamp=T0 + timedelta(minutes=26),
                    user="asha", host="ASHA-PC", source_ip="45.9.148.1",
                    raw={"matched_events": [e.event_id for e in events if e.event_id != "E2001"]})
    return alert, events


def test_a_flood_of_events_is_cut_to_the_important_ones_with_exact_totals():
    alert, events = _flood()
    kept, scope = select_events(alert, events, 60)
    ids = {e.event_id for e in kept}
    assert len(kept) == 60 and {"E1", "E2000", "E2001"} <= ids
    assert scope["matching_events"] == 1502 and scope["counts_by_type"]["failed_login (failure)"] == 1500
    prompt = build_prompt(AgentInput(alert=alert, events=kept, threat_intel=[], evidence_scope=scope))
    assert "E777" not in ids and '"E777"' not in prompt  # an ID the agent cannot see is not offered to it
    assert len(prompt) < 60_000
    assert select_events(alert, events[:10], 60) == (events[:10], None)


# ---------- corrections by code ----------

def _report(**change):
    data = {"alert_category": "c", "severity": "medium", "confidence": "medium", "confidence_reason": "r", "summary": "s",
            "affected_entities": {"users": ["asha"], "hosts": ["ASHA-PC"], "ips": ["45.9.148.1"]},
            "timeline": [{"timestamp": T0.isoformat(), "event_id": "E1", "description": "d"}],
            "claims": [{"claim_id": "C1", "statement": "A logon for asha failed.", "claim_type": "observation",
                        "evidence_event_ids": ["E1"], "contradicting_event_ids": []}],
            "unknowns": [], "proposed_action": {"action_type": "escalate_to_analyst", "target": None, "reason": "r",
                                                "expected_benefit": "b", "possible_impact": "i", "reversible": True}}
    return AgentResult.model_validate({**data, **change})


def test_code_corrects_only_what_it_knows():
    alert, evs = AlertIn(alert_id="A", source="s", rule_name="r", description="d", timestamp=T0), [event(1)]
    bad = _report(affected_entities={"users": ["asha", "ghost"], "hosts": [], "ips": []},
                  timeline=[{"timestamp": "2026-01-01T00:00:00Z", "event_id": "E1", "description": "d"},
                            {"timestamp": T0.isoformat(), "event_id": "E99", "description": "invented"}])
    fixed, fixes = repair_report(bad, alert, evs, [])
    assert len(fixes) == 3 and check_evidence(fixed, alert, evs, []).valid
    assert [t.event_id for t in fixed.timeline] == ["E1"] and fixed.affected_entities.users == ["asha"]
    # a claim resting on an invented record is the agent's to correct
    invented = _report(claims=[{"claim_id": "C1", "statement": "x", "claim_type": "inference",
                                "evidence_event_ids": ["E99"], "contradicting_event_ids": []}])
    fixed, _ = repair_report(invented, alert, evs, [])
    assert not check_evidence(fixed, alert, evs, []).valid


def test_a_corrected_answer_costs_no_second_call_but_still_counts_as_failed(make_client):
    from app.evaluation.real_cases import evaluate_cases
    canned = json.loads((settings.scenarios_dir / "a_suspicious_login" / "fake_agent_output.json").read_text())
    canned["affected_entities"]["users"].append("ghost")
    llm = FakeLLM([json.dumps(canned)])
    client = make_client(lambda case: llm)
    case = client.post("/api/scenarios/a_suspicious_login/submit").json()
    assert case["evidence_check"]["valid"] and len(llm.calls) == 1 and "ghost" in case["code_fixes"][0]
    s = session_of(client)
    rates = evaluate_cases(repo.list_cases(s), lambda i: repo.get_audit(s, i))["all"]
    assert rates["first_try_pass"] == 0 and rates["final_pass"] == 1


def _alice_case():
    """The 20 December report: Alice's own login, then guessing on her account from another IP."""
    evs = [NormalisedEvent(event_id=f"E{i}", timestamp=datetime(2026, 12, 20, 20, 11, 35, tzinfo=UTC), source="auth_log",
                           event_type=kind, outcome=outcome, principal="alice", asset_id="lab-server-01", source_ip=ip)
           for i, kind, outcome, ip in ((1, "successful_login", "success", "198.51.100.20"),
                                        (2, "failed_login", "failure", "198.51.100.66"))]
    claims = [{"claim_id": "C1", "statement": "A login for alice from 198.51.100.66 failed at 2011:35.",
               "claim_type": "observation", "evidence_event_ids": ["E2"]},
              {"claim_id": "C2", "statement": "An unrelated successful login for user alice occurred from 198.51.100.20.",
               "claim_type": "observation", "evidence_event_ids": ["E1"]}]
    report = _report(claims=claims, timeline=[], affected_entities={"users": ["alice"], "hosts": [], "ips": []},
                     summary="Failed logins between 2011:35 and 2012:04.")
    return AlertIn(alert_id="A", source="s", rule_name="r", description="d", timestamp=evs[0].timestamp), evs, report


def test_calling_a_login_unrelated_is_an_inference_and_a_warning():
    alert, evs, report = _alice_case()
    check = check_evidence(report, alert, evs, [])
    assert check.valid  # a warning, so the evaluation numbers do not move
    assert [w for w in check.warnings if "C2 calls activity unrelated" in w and "alice" in w]
    fixed, fixes = tidy_report(report, evs)
    assert [c.claim_type.value for c in fixed.claims] == ["observation", "inference"]
    assert any("C2" in f for f in fixes)


def test_no_warning_when_the_other_activity_shares_nothing_with_the_incident():
    alert, evs, report = _alice_case()
    evs[0] = evs[0].model_copy(update={"principal": "bob"})
    report.claims[1].statement = "An unrelated login for bob occurred from 198.51.100.20."
    assert not [w for w in check_evidence(report, alert, evs, []).warnings if "unrelated" in w]


def test_a_glued_time_is_corrected_only_when_an_event_happened_then():
    _, evs, report = _alice_case()
    fixed, _ = tidy_report(report, evs)
    assert fixed.summary == "Failed logins between 20:11:35 and 2012:04."  # no event at 20:12:04 here: left alone
    assert "at 20:11:35" in fixed.claims[0].statement


def test_wording_corrections_reach_the_case_without_a_failed_check(make_client):
    canned = json.loads((settings.scenarios_dir / "a_suspicious_login" / "fake_agent_output.json").read_text())
    claim = next(c for c in canned["claims"] if c["claim_type"] == "observation")
    claim["statement"] = "Unrelated activity occurred."
    llm = FakeLLM([json.dumps(canned)])
    client = make_client(lambda case: llm)
    case = client.post("/api/scenarios/a_suspicious_login/submit").json()
    assert case["evidence_check"]["valid"] and len(llm.calls) == 1
    shown = next(c for c in case["agent_result"]["claims"] if c["claim_id"] == claim["claim_id"])
    assert shown["claim_type"] == "inference" and any("unrelated" in f for f in case["code_fixes"])
    audit = client.get(f"/api/cases/{case['case_id']}/audit").json()
    assert not any("FAILED" in a["message"] for a in audit)


# ---------- live mode ----------

def test_live_mode_refuses_practice_and_searches_real_events(make_client, monkeypatch):
    monkeypatch.setattr(settings, "data_mode", "live")
    client = make_client(lab_llm)
    assert client.get("/api/scenarios").json() == []
    assert client.post("/api/scenarios/a_suspicious_login/submit").status_code == 409
    live_events.add_events(session_of(client), HOST_SOURCE, [("a", event(1))])
    alert = {"alert_id": "X", "source": "firewall", "rule_name": "r", "description": "d", "timestamp": T0.isoformat(),
             "source_ip": "45.9.148.1"}
    assert client.post("/api/alerts?scenario=a_suspicious_login", json=alert).status_code == 409
    case = client.post("/api/alerts?analyse=false", json=alert).json()
    assert case["log_source"] == WEBHOOK_SOURCE and case["related_event_ids"] == ["E1000001"]


def test_a_real_case_never_gets_a_canned_answer(make_client, monkeypatch):
    monkeypatch.setattr(settings, "data_mode", "live")
    monkeypatch.setattr(settings, "llm_provider", "fake")
    client = make_client(default_llm_for_case)
    live_events.add_events(session_of(client), HOST_SOURCE, [("a", event(1))])
    case = client.post("/api/alerts", json={"alert_id": "X", "source": "f", "rule_name": "r", "description": "d",
                                            "timestamp": T0.isoformat(), "host": "ASHA-PC"}).json()
    assert case["status"] == "FAILED" and "LLM_PROVIDER=gemini" in case["error"] and case["agent_result"] is None


def test_an_address_nobody_was_asked_about_is_unknown(monkeypatch):
    monkeypatch.setattr(settings, "threat_intel_provider", "stub")
    [r] = lookup_indicators(["45.9.148.1"], [], [], HOST_SOURCE)
    assert r.status == IntelStatus.ERROR and "THREAT_INTEL_PROVIDER" in r.error


def test_numbers_can_be_limited_to_real_computers(make_client, monkeypatch):
    client = make_client()
    client.post("/api/scenarios/a_suspicious_login/submit")
    client.post("/api/wazuh/sync")  # not running: nothing
    assert client.get("/api/overview").json()["cases"] == 1
    assert client.get("/api/overview?origin=real").json()["cases"] == 0
    assert client.get("/api/metrics?origin=practice").json()["cases"] == 1
    assert client.get("/api/cases").json()[0]["origin"] == "practice"


# ---------- the whole way: Windows log -> case -> decision -> next case knows about it ----------

def _admin_records(record, minute, user):
    return [win("4720", minute, record, TargetUserName=user, TargetSid=f"S-1-5-21-{record}", SubjectUserName="asha"),
            win("4732", minute + 1, record + 1, TargetUserName="Administrators", TargetSid="S-1-5-32-544",
                MemberSid=f"S-1-5-21-{record}", MemberAccount=f"ASHA-PC\\{user}", SubjectUserName="asha")]


def test_windows_log_to_decision_and_history(make_client, powershell):
    client = make_client(lab_llm)
    powershell.records += _admin_records(1, 0, "helper")
    [case_id] = client.post("/api/monitor/check-now").json()["new_case_ids"]
    case = wait_for(lambda: (c := client.get(f"/api/cases/{case_id}").json())["status"] == "NEEDS_REVIEW" and c)
    assert case["log_source"] == HOST_SOURCE and case["evidence_check"]["valid"]
    assert {"T1136.001", "T1098.007"} <= {t["technique_id"] for t in case["attack_techniques"]}
    p = case["agent_result"]["proposed_action"]
    assert (p["action_type"], p["target"]) == ("disable_account", "helper")
    body = {"decision": "approve", "action_type": p["action_type"], "target": p["target"], "reviewer": REVIEWER[0],
            "reason": "nobody here made it", "report_version": 1}
    done = client.post(f"/api/cases/{case_id}/decision", json=body, auth=REVIEWER).json()
    # a real computer is never changed by CyberTrace itself
    assert done["action_result"]["status"] == "recommended" and "Disable-LocalUser" in done["action_result"]["commands"][0]

    assert client.post("/api/monitor/check-now").json()["new_case_ids"] == []  # the same records again: no new case
    powershell.records += _admin_records(5, 60, "helper2")
    [second] = client.post("/api/monitor/check-now").json()["new_case_ids"]
    [earlier] = client.get(f"/api/cases/{second}").json()["history"]["earlier_cases"]
    assert earlier["case_id"] == case_id and earlier["human_decision"] == "approve"
    recent = client.get("/api/events/recent").json()
    assert recent["sources"][HOST_SOURCE]["events"] == 4 and recent["events"][0]["principal"] == "helper2"


@pytest.mark.parametrize("action", ["escalate_to_analyst", "no_action"])
def test_approving_no_change_on_a_real_case_finishes(client, action):
    """Before Day 28 this crashed looking for a scenario folder named "wazuh" and left the case stuck."""
    s = session_of(client)
    alert = AlertIn(alert_id="A", source="wazuh", rule_name="r", description="d", timestamp=T0, host="ASHA-PC")
    case = repo.create_case(s, alert, WAZUH_SOURCE)
    report = _report(proposed_action={"action_type": action, "target": None, "reason": "r", "expected_benefit": "b",
                                      "possible_impact": "i", "reversible": True})
    check = check_evidence(report, alert, [event(1)], [])
    case = case.model_copy(update={"agent_result": report, "evidence_check": check, "report_version": 1,
                                   "status": "NEEDS_REVIEW"})
    case = decide_case(s, type(case).model_validate(case.model_dump()), DecisionIn(
        decision="approve", reviewer="r", reason="ok", action_type=action, target=None, report_version=1), "r")
    assert case.status.value == ("ESCALATED" if action == "escalate_to_analyst" else "CLOSED")


# ---------- quota and restarts ----------

def test_hourly_limit_analyses_the_most_severe_first(make_client, monkeypatch):
    monkeypatch.setattr(settings, "monitor_max_analyses_per_hour", 1)
    client = make_client(lab_llm)
    submitted = []
    monkeypatch.setattr(client.app.state.worker, "submit", submitted.append)
    alerts = [AlertIn(alert_id=n, source="x", rule_name="r", description="d", timestamp=T0, severity=sev, host="H")
              for n, sev in (("low", "low"), ("critical", "critical"))]
    m = Monitor(client.app.state.db, client.app.state.worker, sources=[Source(HOST_SOURCE, lambda: (2, alerts))])
    low, critical = m.run_once()
    assert submitted == [critical] and m.status["waiting_for_quota"] == 1
    m._started.clear()  # an hour later
    monkeypatch.setattr(client.app.state.worker, "queued", {critical})
    m.run_once()
    assert submitted == [critical, low]


def test_a_case_interrupted_by_a_restart_can_be_run_again(client):
    s = session_of(client)
    case = repo.create_case(s, AlertIn(alert_id="A", source="x", rule_name="r", description="d", timestamp=T0), "lab")
    repo.update_case(s, case, type(case.status).ANALYSING)
    repo.fail_interrupted(s)
    assert repo.get_case(s, case.case_id).status.value == "FAILED"


# ---------- policy on real account names ----------

@pytest.mark.parametrize("target", ["SYSTEM", "ASHA-PC$", "ASHA-PC\\Administrator", "S-1-5-21-1-2-3-1001", "Guest"])
def test_windows_own_accounts_are_protected(target):
    action = ProposedAction(action_type=ActionType.DISABLE_ACCOUNT, target=target, reason="r", expected_benefit="b",
                            possible_impact="i", reversible=True)
    assert not check_policy(action).allowed


# ---------- Gemini reasoning level ----------

def test_thinking_level_is_sent_to_gemini_3_and_dropped_if_refused(monkeypatch):
    from google.genai import errors

    from app.llm.gemini import GeminiLLM, Ping
    llm = GeminiLLM("k", "gemini-3.5-flash-lite", thinking_level="medium")
    seen = []

    class Answer:
        text = '{"answer": "ok"}'

    def call(model, contents, config):
        seen.append(config)
        if "thinking_config" in config:
            raise errors.APIError(400, {"error": {"code": 400, "message": "Thinking level is not supported",
                                                  "status": "INVALID_ARGUMENT"}})
        return Answer()
    monkeypatch.setattr(llm._client.models, "generate_content", call)
    assert llm.generate_json("s", "p", Ping)
    assert seen[0]["thinking_config"] == {"thinking_level": "MEDIUM"}
    assert "thinking_config" not in seen[1] and "response_json_schema" in seen[1]  # the schema is kept


# ---------- the evidence check on real names ----------

def test_everyday_words_are_not_mistaken_for_account_names():
    alert = AlertIn(alert_id="A", source="s", rule_name="r", description="d", timestamp=T0)
    evs = [event(1), event(2, user="user"), event(3, user="Admin"), event(4, ip="2001:db8::5")]

    def claim(text):
        c = {"claim_id": "C1", "statement": text, "claim_type": "observation", "evidence_event_ids": ["E1"],
             "contradicting_event_ids": []}
        return check_evidence(_report(claims=[c]), alert, evs, []).valid
    assert claim("A logon failed for the user asha, who is not an admin.")
    assert not claim("A logon failed for the account Admin.")
    assert not claim("A logon failed from 2001:db8::5.")


def test_attacks_from_before_monitoring_do_not_count_as_detection_time(make_client):
    client = make_client(lab_llm)
    now = datetime.now(UTC)
    alerts = [AlertIn(alert_id=str(h), source="x", rule_name="r", description="d", timestamp=now + timedelta(hours=h),
                      host=f"H{h}") for h in (-5, 0)]
    m = Monitor(client.app.state.db, client.app.state.worker, sources=[Source(HOST_SOURCE, lambda: (2, alerts))])
    m._since = now - timedelta(minutes=1)
    m.run_once()
    assert client.get("/api/metrics").json()["times_seconds"]["detect"]["n"] == 1


# ---------- the five-agent version on a real computer's case ----------

def test_five_agents_work_on_a_real_case(make_client, powershell, monkeypatch):
    from app.lab.analyst import lab_report
    from app.orchestrator.llm_provider import offline_llm
    monkeypatch.setattr(settings, "agent_mode", "five")
    monkeypatch.setattr(settings, "max_events_per_case", 20)
    prompts = []

    def llm_for(case):
        llm = offline_llm(lab_report)
        ask = llm.generate_json

        def spy(system, prompt, schema):
            prompts.append(prompt)
            return ask(system, prompt, schema)
        llm.generate_json = spy
        return llm
    client = make_client(llm_for)
    powershell.records += [win("4625", n / 60, n, TargetUserName="asha", IpAddress="45.9.148.1", LogonType="3")
                           for n in range(1, 101)]
    [case_id] = client.post("/api/monitor/check-now").json()["new_case_ids"]
    case = wait_for(lambda: (c := client.get(f"/api/cases/{case_id}").json())["status"] in ("NEEDS_REVIEW", "FAILED") and c)
    assert case["status"] == "NEEDS_REVIEW", case["error"]
    assert case["evidence_check"]["valid"], case["evidence_check"]["problems"]
    assert case["agent_trace"]["stages"] and case["evidence_scope"]["matching_events"] == 100
    assert len(prompts) == 5 and all('"evidence_scope"' in p for p in prompts[1:])
    assert case["agent_result"]["proposed_action"]["target"] == "45.9.148.1"
    # the prompts stay small, so five calls on a flood of events fit the free quota
    assert max(map(len, prompts)) < 40_000
