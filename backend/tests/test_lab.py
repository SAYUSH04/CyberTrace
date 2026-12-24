"""Day 14: the Docker attack lab, tested without Docker.

FakeLab answers the same `docker exec` commands the real lab does, starting from
auth.log files recorded from the real lab (tests/data/lab_auth_*.log).
"""

import json
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.config import settings
from app.evidence import check_evidence
from app.lab import LAB_SOURCE, docker
from app.lab.actions import execute_lab, lab_state, reset_lab, verify_lab
from app.lab.analyst import lab_report
from app.lab.authlog import parse_auth_log
from app.lab.detect import detect_brute_force
from app.orchestrator.llm_provider import offline_llm
from app.schemas import ActionResult, AgentResult, AlertIn, CheckOutcome, ProposedAction

from .conftest import REVIEWER

DATA = Path(__file__).parent / "data"
GUESSING = (DATA / "lab_auth_guessing.log").read_text()
SUCCESS = (DATA / "lab_auth_success.log").read_text()
ATTACKER = settings.lab_attacker_ip


class FakeLab:
    """Just enough of the lab server: auth.log, iptables DROP rules, account locks, the attacker's probe."""

    def __init__(self, log: str, found_password: bool = False, sensor: str = "",
                 running: dict[str, str] | None = None, files: dict[str, str] | None = None):
        self.log = log
        self.sensor = sensor
        self.running = dict(running or {})  # process name -> exe path
        self.files = dict(files or {})  # path -> sha256
        self.must_change: set[str] = set()
        self.chains: dict[str, list[str]] = {}
        self.jumps: list[str] = []
        self.locked: set[str] = set()
        self.found_password = found_password
        self.commands: list[list[str]] = []
        self.dropped = 0

    def ok(self, out: str = "") -> docker.CommandResult:
        return docker.CommandResult(0, out)

    def fail(self, out: str = "") -> docker.CommandResult:
        return docker.CommandResult(1, out)

    def _line(self, msg: str) -> None:
        self.log += f"{datetime.now(UTC).isoformat()} {settings.lab_host} sshd[9999]: {msg}\n"

    def __call__(self, container: str, cmd: list[str], timeout: float = 30) -> docker.CommandResult:
        self.commands.append([container, *cmd])
        match cmd:
            case ["cat", "/var/log/auth.log"]:
                return self.ok(self.log)
            case ["cat", "/var/log/lab-sensor.log"]:
                return self.ok(self.sensor)
            case ["pgrep", "-x", name]:
                return self.ok("4242\n") if name in self.running else self.fail()
            case ["pgrep", "-f", path]:
                return self.ok("4242\n") if path in self.running.values() else self.fail()
            case ["pkill", "-KILL", "-x", name]:
                if name not in self.running:
                    return self.fail()
                exe = self.running.pop(name)
                self.sensor += json.dumps({"ts": datetime.now(UTC).isoformat(), "host": settings.lab_host,
                                           "type": "process_terminated", "pid": 4242, "user": "alice",
                                           "name": name, "exe": exe}) + "\n"
                return self.ok()
            case ["sha256sum", path]:
                return self.ok(f"{self.files[path]}  {path}") if path in self.files else self.fail("No such file")
            case ["test", "-e", path]:
                return self.ok() if path in self.files else self.fail()
            case ["mkdir", "-p", _] | ["chmod", _, _]:
                return self.ok()
            case ["mv", src, dest]:
                self.files[dest] = self.files.pop(src)
                return self.ok()
            case ["ls", "/var/quarantine"]:
                q = [p.rsplit("/", 1)[1] for p in self.files if p.startswith("/var/quarantine/")]
                return self.ok("\n".join(q)) if q else self.fail()
            case ["rm", "-rf", *paths]:
                self.files = {p: h for p, h in self.files.items() if not p.startswith(tuple(paths))}
                return self.ok()
            case ["sh", "-c", script, "reset", user, _password] if "chpasswd" in script:
                self.must_change.add(user)  # the password changed
                return self.ok()
            case ["chage", "-d", "0", user]:
                return self.ok()
            case ["chage", "-l", user]:
                return self.ok("Last password change : password must be changed" if user in self.must_change
                               else "Last password change : Dec 16, 2026")
            case ["sh", "-c", script] if "chpasswd" in script:
                self.must_change.clear()
                return self.ok()
            case ["sh", "-c", ": > /var/ossec/logs/alerts/alerts.json"]:
                raise docker.LabUnavailable("lab container ct-lab-wazuh is not running")  # Wazuh is optional
            case ["sh", "-c", ": > /var/log/auth.log; : > /var/log/lab-sensor.log"]:
                self.log = self.sensor = ""
                return self.ok()
            case ["/lab/probe.sh"]:
                if any(ATTACKER in r for r in self.chains.get("CT-BLOCK", [])) and "CT-BLOCK" in self.jumps:
                    self.dropped += 2
                    return self.ok("PORT_BLOCKED\n")
                if not self.found_password:
                    return self.ok("PORT_OPEN\n")
                if "alice" in self.locked or "alice" in self.must_change:
                    self._line(f"Failed password for alice from {ATTACKER} port 50000 ssh2")
                    return self.ok("PORT_OPEN\nLOGIN_FAILED\n")
                self._line(f"Accepted password for alice from {ATTACKER} port 50000 ssh2")
                return self.ok("PORT_OPEN\nLOGIN_OK\n")
            case ["iptables", "-L", chain, "-n"]:
                return self.ok() if chain in self.chains else self.fail("No chain")
            case ["iptables", "-N", chain]:
                self.chains.setdefault(chain, [])
                return self.ok()
            case ["iptables", "-C", "INPUT", "-j", chain]:
                return self.ok() if chain in self.jumps else self.fail()
            case ["iptables", "-I", "INPUT", "1", "-j", chain]:
                self.jumps.append(chain)
                return self.ok()
            case ["iptables", "-D", "INPUT", "-j", chain]:
                if chain in self.jumps:
                    self.jumps.remove(chain)
                    return self.ok()
                return self.fail()
            case ["iptables", "-C", chain, "-s", ip, "-j", "DROP"]:
                return self.ok() if f"-s {ip}" in self.chains.get(chain, []) else self.fail()
            case ["iptables", "-D", chain, "-s", ip, "-j", "DROP"]:  # Day 19: undo a block
                rules = self.chains.get(chain, [])
                if f"-s {ip}" in rules:
                    rules.remove(f"-s {ip}")
                    return self.ok()
                return self.fail("Bad rule")
            case ["iptables", "-A", chain, *rule]:
                self.chains.setdefault(chain, []).append(" ".join(rule[:2]) if rule[0] == "-s" else " ".join(rule))
                return self.ok()
            case ["iptables", "-F", chain]:
                self.chains[chain] = []
                return self.ok()
            case ["iptables", "-X", chain]:
                self.chains.pop(chain, None)
                return self.ok()
            case ["iptables", "-L", "CT-BLOCK", "-v", "-n", "-x"]:
                rows = [f"{self.dropped} {self.dropped * 60} DROP 0 -- * * {r.split()[1]} 0.0.0.0/0"
                        for r in self.chains.get("CT-BLOCK", [])]
                return self.ok("Chain CT-BLOCK\n pkts bytes target\n" + "\n".join(rows))
            case ["iptables", "-S", chain]:
                return self.ok("\n".join(f"-A {chain} {r}/32 -j DROP" for r in self.chains.get(chain, [])))
            case ["id", "-u", user]:
                return self.ok("1001") if user in settings.lab_users else self.fail("no such user")
            case ["usermod", "-L", user]:
                self.locked.add(user)
                return self.ok()
            case ["usermod", "-U", user]:
                self.locked.discard(user)
                return self.ok()
            case ["pkill", "-KILL", "-u", _]:
                return self.fail()
            case ["passwd", "-S", user]:
                return self.ok(f"{user} {'L' if user in self.locked else 'P'} 2026-12-16 0 99999 7 -1")
            case ["rm", "-f", "/tmp/found_password"]:
                self.found_password = False
                return self.ok()
        raise AssertionError(f"unexpected lab command {cmd}")


@pytest.fixture
def lab(monkeypatch):
    def _make(log: str, **kw) -> FakeLab:
        fake = FakeLab(log, **kw)
        monkeypatch.setattr(docker, "RUNNER", fake)
        monkeypatch.setattr(settings, "lab_verify_wait_seconds", 0)
        return fake
    return _make


def lab_llm(case):
    return offline_llm(lab_report)


def action(kind: str, target: str | None) -> ProposedAction:
    return ProposedAction(action_type=kind, target=target, reason="r", expected_benefit="b",
                          possible_impact="i", reversible=True)


def done(a: ProposedAction, detail: str = "done") -> ActionResult:
    """An action result as if the action had just run (to test a check on its own)."""
    return ActionResult(action_type=a.action_type, target=a.target, status="succeeded", simulated=False,
                        detail=detail, executed_at=datetime.now(UTC))


# ---------- parsing and detection ----------

def test_auth_log_lines_become_events():
    events = parse_auth_log(SUCCESS)
    kinds = {e.event_type for e in events}
    assert {"successful_login", "failed_login", "invalid_user", "session_opened", "session_closed"} <= kinds
    failed = [e for e in events if e.event_type == "failed_login"]
    assert all(e.source_ip == ATTACKER and e.asset_id == settings.lab_host for e in failed)
    assert all(re.fullmatch(r"E1\d{4}", e.event_id) for e in events)
    assert failed[0].raw["line"].endswith("ssh2") and failed[0].raw["invalid_user"] is True  # admin
    assert all(e.timestamp.tzinfo is not None for e in events)


def test_lines_without_timezone_or_from_other_programs_are_skipped():
    text = ("2026-12-16T19:00:00 lab-server-01 sshd[1]: Failed password for alice from 1.2.3.4 port 1 ssh2\n"
            "2026-12-16T19:00:00+00:00 lab-server-01 sudo[1]: Failed password for alice from 1.2.3.4 port 1 ssh2\n"
            "garbage\n")
    assert parse_auth_log(text) == []


def test_guessing_without_success_is_a_medium_alert():
    [alert] = detect_brute_force(parse_auth_log(GUESSING))
    assert alert.source_ip == ATTACKER and alert.rule_name == "SSH password guessing"
    assert alert.severity.value == "medium" and alert.user == "alice"
    assert len(alert.raw["matched_events"]) == 10


def test_guessing_then_success_is_a_high_alert():
    events = parse_auth_log(SUCCESS)
    [alert] = detect_brute_force(events)
    success = next(e for e in events if e.event_type == "successful_login" and e.source_ip == ATTACKER)
    assert alert.severity.value == "high" and "followed by success" in alert.rule_name
    assert alert.raw["matched_events"][-1] == success.event_id


def test_a_few_failures_or_a_normal_login_raise_no_alert():
    lines = [line for line in GUESSING.splitlines() if "Failed password" in line][:4]
    assert detect_brute_force(parse_auth_log("\n".join(lines))) == []


# ---------- the offline analyst passes the evidence check ----------

@pytest.mark.parametrize(("log", "kind", "target"), [(GUESSING, "block_ip", ATTACKER),
                                                    (SUCCESS, "disable_account", "alice")])
def test_offline_lab_report_passes_the_evidence_check(log, kind, target):
    from app.agents.single.agent import AgentInput, build_prompt

    events = parse_auth_log(log)
    [alert] = detect_brute_force(events)
    result = AgentResult.model_validate_json(lab_report(build_prompt(AgentInput(alert=alert, events=events, threat_intel=[]))))
    check = check_evidence(result, alert, events, [], {})
    assert check.valid, check.problems
    assert check.warnings == []
    assert (result.proposed_action.action_type.value, result.proposed_action.target) == (kind, target)


# ---------- real actions and post-action checks (against FakeLab) ----------

def test_block_ip_adds_a_drop_rule_and_the_check_sees_dropped_packets(lab):
    fake = lab(GUESSING)
    result = execute_lab(action("block_ip", ATTACKER))
    assert result.status.value == "succeeded" and result.simulated is False
    assert "CT-BLOCK" in fake.jumps and fake.chains["CT-BLOCK"] == [f"-s {ATTACKER}"]
    check = verify_lab(action("block_ip", ATTACKER), result)
    assert check.outcome == CheckOutcome.EFFECTIVE, check.explanation
    assert [e.source for e in check.evidence_events] == ["lab_system_state", "lab_firewall", "lab_probe"]
    assert lab_state()["blocked_ips"] == [ATTACKER]


def test_block_check_is_not_effective_when_the_rule_is_missing(lab):
    lab(GUESSING)
    check = verify_lab(action("block_ip", ATTACKER), done(action("block_ip", ATTACKER)))
    assert check.outcome == CheckOutcome.NOT_EFFECTIVE


def test_disable_account_locks_and_the_check_sees_the_refused_retry(lab):
    fake = lab(SUCCESS, found_password=True)
    result = execute_lab(action("disable_account", "alice"))
    assert result.status.value == "succeeded" and "alice" in fake.locked
    check = verify_lab(action("disable_account", "alice"), result)
    assert check.outcome == CheckOutcome.EFFECTIVE, check.explanation
    assert check.evidence_events[-1].event_type == "failed_login"


def test_disable_check_is_not_effective_if_the_account_still_logs_in(lab):
    lab(SUCCESS, found_password=True)
    check = verify_lab(action("disable_account", "alice"), done(action("disable_account", "alice")))
    assert check.outcome == CheckOutcome.NOT_EFFECTIVE


@pytest.mark.parametrize(("kind", "target"), [("disable_account", "nobody"), ("disable_account", "al;ice"),
                                              ("isolate_host", "dc-01"), ("block_ip", "1.2.3.4; rm -rf /")])
def test_bad_targets_fail_without_running_anything_dangerous(lab, kind, target):
    fake = lab(GUESSING)
    result = execute_lab(action(kind, target))
    assert result.status.value == "failed"
    assert not fake.locked and not any(fake.chains.values())


def test_reset_undoes_everything(lab):
    fake = lab(SUCCESS, found_password=True)
    execute_lab(action("block_ip", ATTACKER))
    execute_lab(action("disable_account", "alice"))
    reset_lab()
    assert lab_state() == {"blocked_ips": [], "locked_accounts": [], "isolated": False, "quarantined_files": []}
    assert fake.log == "" and fake.found_password is False


def test_lab_down_fails_the_action_instead_of_pretending(monkeypatch):
    def down(container, cmd, timeout=30):
        raise docker.LabUnavailable("lab container ct-lab-target is not running")
    monkeypatch.setattr(docker, "RUNNER", down)
    result = execute_lab(action("block_ip", ATTACKER))
    assert result.status.value == "failed" and "not running" in result.detail


# ---------- through the API ----------

def test_detect_then_approve_runs_a_real_lab_block(make_client, lab):
    fake = lab(GUESSING)
    client = make_client(lab_llm)
    r = client.post("/api/lab/detect")
    assert r.status_code == 200, r.text
    [case_id] = r.json()["new_case_ids"]
    case = client.get(f"/api/cases/{case_id}").json()
    assert case["status"] == "NEEDS_REVIEW" and case["log_source"] == LAB_SOURCE
    assert case["evidence_check"]["valid"]
    # running detect again does not open a second case for the same attack
    assert client.post("/api/lab/detect").json()["already_open"] == [case["alert"]["alert_id"]]

    body = {"decision": "approve", "action_type": "block_ip", "target": ATTACKER,
            "reviewer": REVIEWER[0], "reason": "test", "report_version": 1}
    case = client.post(f"/api/cases/{case_id}/decision", json=body, auth=REVIEWER).json()
    assert case["status"] == "CLOSED"
    assert case["action_result"]["simulated"] is False and case["action_result"]["commands"]
    assert case["post_action_check"]["outcome"] == "effective"
    assert ["ct-lab-target", "iptables", "-A", "CT-BLOCK", "-s", ATTACKER, "-j", "DROP"] in fake.commands
    stages = [a["stage"] for a in client.get(f"/api/cases/{case_id}/audit").json()]
    assert stages.count("action") == 1 and "post_action_check" in stages


def test_lab_status_and_reset(make_client, lab):
    lab(GUESSING)
    client = make_client(lab_llm)
    assert client.get("/api/lab/status").json()["running"] is True
    assert client.post("/api/lab/reset").status_code == 401  # reviewer login needed
    assert client.post("/api/lab/reset", auth=REVIEWER).status_code == 200


def test_detect_when_lab_is_down_is_503(make_client, monkeypatch):
    def down(container, cmd, timeout=30):
        raise docker.LabUnavailable("not running")
    monkeypatch.setattr(docker, "RUNNER", down)
    client = make_client(lab_llm)
    assert client.post("/api/lab/detect").status_code == 503
    assert client.get("/api/lab/status").json()["running"] is False


@pytest.mark.parametrize("said", [
    "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
    "failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct",
])
def test_docker_not_started_means_lab_not_running(make_client, monkeypatch, said):
    monkeypatch.setattr(docker.subprocess, "run", lambda cmd, **_: subprocess.CompletedProcess(cmd, 1, "", said))
    monkeypatch.setattr(docker, "RUNNER", docker._docker_exec)
    assert make_client(lab_llm).get("/api/lab/status").json()["running"] is False


def test_alert_needs_no_docker_to_validate():
    AlertIn.model_validate(detect_brute_force(parse_auth_log(GUESSING))[0].model_dump())
