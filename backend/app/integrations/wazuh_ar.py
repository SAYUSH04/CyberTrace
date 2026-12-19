"""Day 27: run an approved action for real on an opted-in team laptop, through Wazuh active response.

How it works:
1. The reviewer approves block_ip or disable_account on a Wazuh case about a laptop.
2. CyberTrace asks the Wazuh manager's API (from inside the container, with docker exec; port 55000 is
   not published) to run the CyberTrace script (agent/windows/cybertrace-ar.cmd) on that laptop's agent.
3. The script does the action and writes an Application event "CyberTrace <nonce> ... done/failed".
4. The agent sends that event back; Wazuh rule 100200 (done) or 100201 (refused/failed) raises an alert,
   and CyberTrace reads it as the post-action check.

Two opt-ins, both needed: the laptop's agent name is in WAZUH_AR_HOSTS, and the laptop has the script
installed (without it Wazuh has nothing to run, and the check finds no report). Only these actions and
their undo exist: block_ip / unblock_ip and disable_account / enable_account. The script itself refuses
administrator and built-in accounts.
"""

import json
import time
from datetime import UTC, datetime

from ..config import REPO_ROOT, settings
from ..lab.docker import LabUnavailable, run
from ..schemas import ActionResult, ActionStatus, ActionType, CheckOutcome, PostActionCheck, ProposedAction
from .wazuh import parse_alerts, read_alerts_text, to_event

LAPTOP_ACTIONS = {ActionType.BLOCK_IP: "block_ip", ActionType.DISABLE_ACCOUNT: "disable_account"}
UNDO = {"block_ip": "unblock_ip", "disable_account": "enable_account"}
SCRIPT = "!cybertrace-ar.cmd"
API = "https://localhost:55000"


class ARFailed(RuntimeError):
    pass


def ar_hosts() -> set[str]:
    return {h.strip().lower() for h in settings.wazuh_ar_hosts.split(",") if h.strip()}


def can_run_on(host: str | None, action: ActionType) -> bool:
    return bool(host) and host.lower() in ar_hosts() and action in LAPTOP_ACTIONS


def _credentials() -> tuple[str, str]:
    if settings.wazuh_api_user and settings.wazuh_api_password:
        return settings.wazuh_api_user, settings.wazuh_api_password
    env = REPO_ROOT / "lab" / "wazuh" / "api.env"
    if not env.exists():
        raise ARFailed("no Wazuh API user: start Wazuh with `python scripts/lab.py up --agents`")
    values = dict(line.split("=", 1) for line in env.read_text(encoding="utf-8").splitlines() if "=" in line)
    return values.get("API_USERNAME", ""), values.get("API_PASSWORD", "")


def _api(method: str, path: str, body: dict | None = None) -> dict:
    """Call the Wazuh API from inside the manager container. Returns the JSON answer."""
    user, password = _credentials()
    login = run(settings.wazuh_container, ["curl", "-sk", "-u", f"{user}:{password}", "-X", "POST",
                                           f"{API}/security/user/authenticate?raw=true"], timeout=30)
    token = login.output.strip()
    if not login.ok or not token.startswith("ey"):
        raise ARFailed(f"Wazuh API login failed: {login.output.strip()[:200]}")
    cmd = ["curl", "-sk", "-X", method, "-H", f"Authorization: Bearer {token}", f"{API}{path}"]
    if body is not None:
        cmd[3:3] = ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    answer = run(settings.wazuh_container, cmd, timeout=30)
    try:
        return json.loads(answer.output)
    except ValueError as exc:
        raise ARFailed(f"Wazuh API answered with something that is not JSON: {answer.output[:200]}") from exc


def find_agent(host: str) -> dict:
    data = _api("GET", f"/agents?name={host}&select=id,name,status")
    items = (data.get("data") or {}).get("affected_items") or []
    if not items:
        raise ARFailed(f"no Wazuh agent named {host}")
    agent = items[0]
    if agent.get("status") != "active":
        raise ARFailed(f"the Wazuh agent on {host} is {agent.get('status')}, not active (is the laptop on?)")
    return agent


def _send(host: str, verb: str, target: str, nonce: str) -> tuple[str, list[str]]:
    agent = find_agent(host)
    body = {"command": SCRIPT, "arguments": [],
            "alert": {"data": {"cybertrace_action": verb, "cybertrace_target": target, "cybertrace_nonce": nonce}}}
    answer = _api("PUT", f"/active-response?agents_list={agent['id']}", body)
    sent = (answer.get("data") or {}).get("total_affected_items", 0)
    log = [f"Wazuh API: PUT /active-response?agents_list={agent['id']} ({host}) command {SCRIPT} "
           f"{verb} {target} [{nonce}]", f"-> {answer.get('message', answer)}"]
    if not sent:
        raise ARFailed(f"Wazuh did not send the action to {host}: {answer.get('message') or answer}")
    return agent["id"], log


def execute_laptop(action: ProposedAction, host: str, case_id: str) -> ActionResult:
    verb = LAPTOP_ACTIONS[action.action_type]
    nonce = f"{case_id}:{verb}"
    now = datetime.now(UTC)
    try:
        _, log = _send(host, verb, action.target or "", nonce)
    except (ARFailed, LabUnavailable) as exc:
        return ActionResult(action_type=action.action_type, target=action.target, status=ActionStatus.FAILED,
                            simulated=False, executed_on=host, executed_at=now,
                            detail=f"Not run on {host}: {exc}", commands=[])
    return ActionResult(action_type=action.action_type, target=action.target, status=ActionStatus.SUCCEEDED,
                        simulated=False, executed_on=host, executed_at=now, commands=log,
                        detail=f"Sent {verb} {action.target} to {host} through Wazuh active response; "
                               "waiting for the laptop's report")


def _reports(nonce: str):
    """CyberTrace result events (rules 100200/100201) carrying this nonce, newest last."""
    out = []
    for number, alert in parse_alerts(read_alerts_text()):
        if alert["rule"]["id"] in ("100200", "100201") and nonce in json.dumps(alert.get("data", {})):
            out.append((alert["rule"]["id"], to_event(number, alert)))
    return out


def verify_laptop(result: ActionResult, case_id: str, wait: float | None = None) -> PostActionCheck:
    """Wait for the laptop's own report of the action. Effective only if it says done."""
    verb = LAPTOP_ACTIONS[result.action_type]
    nonce = f"{case_id}:{verb}"
    deadline = time.monotonic() + (settings.wazuh_ar_verify_seconds if wait is None else wait)
    while True:
        found = _reports(nonce)
        if found:
            rule, event = found[-1]
            done = rule == "100200"
            return PostActionCheck(
                outcome=CheckOutcome.EFFECTIVE if done else CheckOutcome.NOT_EFFECTIVE,
                explanation=(f"{result.executed_on} reported: {event.message.split(' [Wazuh')[0]}"),
                evidence_event_ids=[event.event_id], evidence_events=[event], checked_at=datetime.now(UTC))
        if time.monotonic() >= deadline:
            return PostActionCheck(
                outcome=CheckOutcome.INCONCLUSIVE, checked_at=datetime.now(UTC),
                explanation=f"No report from {result.executed_on} within "
                            f"{settings.wazuh_ar_verify_seconds:.0f} s: is the CyberTrace script installed there "
                            "(docs/WAZUH_AGENTS.md), and is the laptop on?")
        time.sleep(2)


def undo_laptop(done: ActionResult, case_id: str) -> ActionResult:
    verb = UNDO[LAPTOP_ACTIONS[done.action_type]]
    nonce = f"{case_id}:{verb}"
    now = datetime.now(UTC)
    try:
        _, log = _send(done.executed_on or "", verb, done.target or "", nonce)
    except (ARFailed, LabUnavailable) as exc:
        return ActionResult(action_type=done.action_type, target=done.target, status=ActionStatus.FAILED,
                            simulated=False, executed_on=done.executed_on, executed_at=now,
                            detail=f"Undo not sent to {done.executed_on}: {exc}")
    return ActionResult(action_type=done.action_type, target=done.target, status=ActionStatus.SUCCEEDED,
                        simulated=False, executed_on=done.executed_on, executed_at=now, commands=log,
                        detail=f"Sent {verb} {done.target} to {done.executed_on} through Wazuh active response")
