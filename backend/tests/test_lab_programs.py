"""Day 15: endpoint sensor, suspicious-program detection and the new lab actions (no Docker needed)."""

from pathlib import Path

import pytest

from app.agents.single.agent import AgentInput, build_prompt
from app.config import settings
from app.evidence import check_evidence
from app.lab.actions import execute_lab, verify_lab
from app.lab.analyst import lab_report
from app.lab.authlog import parse_auth_log
from app.lab.detect import detect_all, suspicious_path
from app.lab.sensor import parse_sensor_log
from app.schemas import AgentResult, CheckOutcome

from .conftest import REVIEWER
from .test_lab import FakeLab, action, done, lab, lab_llm  # noqa: F401  (lab is a fixture)

DATA = Path(__file__).parent / "data"
AUTH = (DATA / "lab_malware_auth.log").read_text()
SENSOR = (DATA / "lab_malware_sensor.log").read_text()
MINER = "/tmp/.cache/kworkerd"
SHA = "8ac215ec4c1ce4a9c23a10cd3e5898d60419bdfab1ac7444d6bdd1690701de24"


def events():
    return sorted(parse_auth_log(AUTH) + parse_sensor_log(SENSOR), key=lambda e: e.timestamp)


def dropped_only():
    """The same attack, but the file never ran (no process_start line)."""
    return "\n".join(line for line in SENSOR.splitlines() if "process_start" not in line)


def test_sensor_lines_become_events():
    evs = parse_sensor_log(SENSOR + "not json\n")
    start = next(e for e in evs if e.event_type == "process_start")
    created = next(e for e in evs if e.event_type == "file_created")
    assert start.process == "kworkerd" and start.file_path == MINER and start.principal == "alice"
    assert created.file_path == MINER and created.raw["sha256"] == SHA and created.raw["executable"]
    assert all(e.event_id.startswith("E2") for e in evs)


@pytest.mark.parametrize(("path", "suspicious"), [(MINER, True), ("/dev/shm/x", True), ("/home/alice/.x/run", True),
                                                  ("/usr/bin/python3", False), ("/home/alice/tool", False), (None, False)])
def test_suspicious_path(path, suspicious):
    assert suspicious_path(path) is suspicious


def test_running_miner_raises_exec_alert_and_brute_force_alert():
    alerts = detect_all(events())
    rules = [a.raw["rule_id"] for a in alerts]
    assert rules == ["LAB-SSH-BRUTE", "LAB-EXEC-TMP"]
    exec_alert = alerts[1]
    assert exec_alert.severity.value == "high" and exec_alert.user == "alice" and exec_alert.raw["path"] == MINER


def test_dropped_file_raises_file_alert():
    evs = parse_auth_log(AUTH) + parse_sensor_log(dropped_only())
    [file_alert] = [a for a in detect_all(evs) if a.raw["rule_id"] != "LAB-SSH-BRUTE"]
    assert file_alert.raw["rule_id"] == "LAB-FILE-TMP" and file_alert.severity.value == "medium"


@pytest.mark.parametrize(("sensor", "kind", "target"), [(SENSOR, "kill_process", "kworkerd"),
                                                       (dropped_only(), "quarantine_file", MINER)])
def test_offline_report_for_programs_passes_the_evidence_check(sensor, kind, target):
    evs = sorted(parse_auth_log(AUTH) + parse_sensor_log(sensor), key=lambda e: e.timestamp)
    alert = [a for a in detect_all(evs) if a.raw["rule_id"] != "LAB-SSH-BRUTE"][0]
    result = AgentResult.model_validate_json(lab_report(build_prompt(AgentInput(alert=alert, events=evs, threat_intel=[]))))
    check = check_evidence(result, alert, evs, [], {})
    assert check.valid, check.problems
    assert check.warnings == []
    assert (result.proposed_action.action_type.value, result.proposed_action.target) == (kind, target)


# ---------- real actions against FakeLab ----------

def test_kill_process_and_check(lab):  # noqa: F811
    fake = lab(AUTH, sensor=SENSOR, running={"kworkerd": MINER})
    a = action("kill_process", "kworkerd")
    result = execute_lab(a)
    assert result.status.value == "succeeded" and "kworkerd" not in fake.running
    check = verify_lab(a, result)
    assert check.outcome == CheckOutcome.EFFECTIVE, check.explanation
    assert [e.event_type for e in check.evidence_events] == ["process_list", "process_terminated"]


def test_kill_process_that_is_not_running_fails(lab):  # noqa: F811
    lab(AUTH, sensor=SENSOR)
    assert execute_lab(action("kill_process", "kworkerd")).status.value == "failed"


def test_kill_check_not_effective_if_still_running(lab):  # noqa: F811
    lab(AUTH, sensor=SENSOR, running={"kworkerd": MINER})
    a = action("kill_process", "kworkerd")
    assert verify_lab(a, done(a)).outcome == CheckOutcome.NOT_EFFECTIVE


def test_quarantine_file_and_check(lab):  # noqa: F811
    fake = lab(AUTH, sensor=dropped_only(), files={MINER: SHA})
    a = action("quarantine_file", MINER)
    result = execute_lab(a)
    assert result.status.value == "succeeded", result.detail
    assert fake.files == {f"/var/quarantine/{SHA}": SHA}
    check = verify_lab(a, result)
    assert check.outcome == CheckOutcome.EFFECTIVE, check.explanation


def test_quarantine_check_warns_when_the_program_still_runs(lab):  # noqa: F811
    lab(AUTH, sensor=SENSOR, files={MINER: SHA}, running={"kworkerd": MINER})
    a = action("quarantine_file", MINER)
    check = verify_lab(a, execute_lab(a))
    assert check.outcome == CheckOutcome.NOT_EFFECTIVE and "still running" in check.explanation


@pytest.mark.parametrize("path", ["/etc/passwd", "/tmp/../etc/shadow", "relative/file", "/tmp/missing"])
def test_quarantine_refuses_paths_outside_user_folders_or_missing(lab, path):  # noqa: F811
    fake = lab(AUTH, files={"/etc/passwd": SHA})
    assert execute_lab(action("quarantine_file", path)).status.value == "failed"
    assert "/etc/passwd" in fake.files


def test_reset_password_and_check(lab):  # noqa: F811
    fake = lab(AUTH, found_password=True)
    a = action("reset_password", "alice")
    result = execute_lab(a)
    assert result.status.value == "succeeded" and "alice" in fake.must_change
    assert not any("sunshine" in c or len(c) > 200 for c in result.commands)  # the new password is never recorded
    check = verify_lab(a, result)
    assert check.outcome == CheckOutcome.EFFECTIVE, check.explanation


def test_malware_case_through_the_api(make_client, lab):  # noqa: F811
    fake = lab(AUTH, sensor=SENSOR, running={"kworkerd": MINER})
    client = make_client(lab_llm)
    new = client.post("/api/lab/detect").json()["new_case_ids"]
    cases = [client.get(f"/api/cases/{c}").json() for c in new]
    [case] = [c for c in cases if c["alert"]["raw"]["rule_id"] == "LAB-EXEC-TMP"]
    assert case["status"] == "NEEDS_REVIEW" and case["evidence_check"]["valid"]
    body = {"decision": "approve", "action_type": "kill_process", "target": "kworkerd",
            "reviewer": REVIEWER[0], "reason": "miner", "report_version": 1}
    case = client.post(f"/api/cases/{case['case_id']}/decision", json=body, auth=REVIEWER).json()
    assert case["status"] == "CLOSED" and case["post_action_check"]["outcome"] == "effective"
    assert not fake.running
    assert settings.lab_host in case["action_result"]["detail"]
