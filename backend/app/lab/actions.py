"""Real response actions inside the lab, and a real post-action check.

Only the lab server (ct-lab-target) is ever changed, and only through these
fixed commands; the target comes from the approved proposal and has already
passed the backend policy check. Every command and its output is kept in the
result so the audit log shows exactly what ran.

    block_ip         iptables: DROP everything from the IP (chain CT-BLOCK)
    disable_account  usermod -L (lock the password) + end the user's running sessions
    isolate_host     iptables: DROP all traffic except loopback (chain CT-ISOLATE)
    kill_process     pkill -KILL -x <name>                                   (Day 15)
    quarantine_file  move the file to /var/quarantine/<sha256>, no permissions (Day 15)
    reset_password   random new password + must change at next login + end sessions (Day 15)

The post-action check looks at three kinds of evidence:
    1. system state  - is the rule / lock really there?
    2. a probe       - the lab machine with that IP tries again (port, and the stolen password if it has one)
    3. auth.log      - did anything from the IP / for the user reach sshd after the action?
"""

import ipaddress
import re
import secrets
import time
from datetime import UTC, datetime, timedelta

from ..config import settings
from ..schemas import (
    ActionResult,
    ActionStatus,
    ActionType,
    CheckOutcome,
    NormalisedEvent,
    Outcome,
    PostActionCheck,
    ProposedAction,
)
from .authlog import lab_events
from .docker import LabUnavailable, on_target, run

BLOCK_CHAIN = "CT-BLOCK"
ISOLATE_CHAIN = "CT-ISOLATE"
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
PROCESS_RE = re.compile(r"^[\w.+-]{1,15}$")  # pkill -x matches the 15-character kernel name
QUARANTINE_DIR = "/var/quarantine"
QUARANTINE_FROM = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def _note(log: list[str], command: str, result) -> None:
    out = result.output.strip()
    log.append(f"$ {command}" + (f"\n{out}" if out else ""))


def _ensure_chain(chain: str, log: list[str]) -> None:
    if not on_target("iptables", "-L", chain, "-n").ok:
        r = on_target("iptables", "-N", chain)
        _note(log, f"iptables -N {chain}", r)
    if not on_target("iptables", "-C", "INPUT", "-j", chain).ok:
        r = on_target("iptables", "-I", "INPUT", "1", "-j", chain)
        _note(log, f"iptables -I INPUT 1 -j {chain}", r)
        if not r.ok:
            raise RuntimeError(r.output.strip() or "iptables failed")


def _block_ip(ip: str, log: list[str]) -> str:
    ipaddress.ip_address(ip)  # policy checked this already; never pass anything else to iptables
    _ensure_chain(BLOCK_CHAIN, log)
    if on_target("iptables", "-C", BLOCK_CHAIN, "-s", ip, "-j", "DROP").ok:
        return f"{ip} was already blocked by a DROP rule in {BLOCK_CHAIN} on {settings.lab_host}"
    r = on_target("iptables", "-A", BLOCK_CHAIN, "-s", ip, "-j", "DROP")
    _note(log, f"iptables -A {BLOCK_CHAIN} -s {ip} -j DROP", r)
    if not r.ok:
        raise RuntimeError(r.output.strip() or "iptables failed")
    return f"Added firewall rule on {settings.lab_host}: iptables -A {BLOCK_CHAIN} -s {ip} -j DROP"


def _disable_account(user: str, log: list[str]) -> str:
    if not USER_RE.match(user):
        raise RuntimeError(f"{user!r} is not a valid Linux user name")
    if not on_target("id", "-u", user).ok:
        raise RuntimeError(f"there is no account {user!r} on {settings.lab_host}")
    r = on_target("usermod", "-L", user)
    _note(log, f"usermod -L {user}", r)
    if not r.ok:
        raise RuntimeError(r.output.strip() or "usermod failed")
    k = on_target("pkill", "-KILL", "-u", user)  # exit 1 just means no running sessions
    log.append(f"$ pkill -KILL -u {user}  (exit {k.returncode})")
    ended = "and ended its running sessions" if k.ok else "(it had no running sessions)"
    return f"Locked account {user} on {settings.lab_host} with usermod -L {ended}"


def _isolate_host(host: str, log: list[str]) -> str:
    if host != settings.lab_host:
        raise RuntimeError(f"{host!r} is not a lab host; only {settings.lab_host} can be isolated in the lab")
    _ensure_chain(ISOLATE_CHAIN, log)
    for cmd in (["iptables", "-F", ISOLATE_CHAIN], ["iptables", "-A", ISOLATE_CHAIN, "-i", "lo", "-j", "RETURN"],
                ["iptables", "-A", ISOLATE_CHAIN, "-j", "DROP"]):
        r = on_target(*cmd)
        _note(log, f"{' '.join(cmd)}", r)
        if not r.ok:
            raise RuntimeError(r.output.strip() or "iptables failed")
    return f"Isolated {host}: all incoming traffic except loopback is dropped (chain {ISOLATE_CHAIN})"


def _kill_process(name: str, log: list[str]) -> str:
    if not PROCESS_RE.match(name):
        raise RuntimeError(f"{name!r} is not a process name pkill can match exactly")
    pids = on_target("pgrep", "-x", name).output.split()
    r = on_target("pkill", "-KILL", "-x", name)
    _note(log, f"pkill -KILL -x {name}", r)
    if not r.ok:
        raise RuntimeError(f"no running process named {name} on {settings.lab_host}")
    return f"Killed {len(pids)} running {name} process(es) on {settings.lab_host} (pid {', '.join(pids)})"


def _file_hash(path: str) -> str | None:
    out = on_target("sha256sum", path).output.split()
    return out[0] if out and SHA_RE.match(out[0]) else None


def _quarantine_file(path: str, log: list[str]) -> str:
    if not path.startswith(QUARANTINE_FROM) or ".." in path.split("/"):
        raise RuntimeError(f"the lab only quarantines files under {', '.join(QUARANTINE_FROM)}")
    digest = _file_hash(path)
    if digest is None:
        raise RuntimeError(f"{path} does not exist on {settings.lab_host}")
    dest = f"{QUARANTINE_DIR}/{digest}"
    for cmd in (["mkdir", "-p", QUARANTINE_DIR], ["chmod", "700", QUARANTINE_DIR], ["mv", path, dest],
                ["chmod", "000", dest]):
        r = on_target(*cmd)
        _note(log, " ".join(cmd), r)
        if not r.ok:
            raise RuntimeError(r.output.strip() or f"{cmd[0]} failed")
    return f"Moved {path} to {dest} on {settings.lab_host} (sha256 {digest}); it can no longer be run"


def _reset_password(user: str, log: list[str]) -> str:
    if not USER_RE.match(user) or not on_target("id", "-u", user).ok:
        raise RuntimeError(f"there is no account {user!r} on {settings.lab_host}")
    new_password = secrets.token_urlsafe(18)  # never shown or stored: the user sets their own at next login
    # The values are passed as arguments ($1, $2), never pasted into the shell text.
    r = on_target("sh", "-c", 'printf "%s:%s\\n" "$1" "$2" | chpasswd', "reset", user, new_password)
    _note(log, f"chpasswd  ({user}: new random password, not recorded)", r)
    if not r.ok:
        raise RuntimeError(r.output.strip() or "chpasswd failed")
    r = on_target("chage", "-d", "0", user)
    _note(log, f"chage -d 0 {user}  (must choose a new password at next login)", r)
    k = on_target("pkill", "-KILL", "-u", user)
    log.append(f"$ pkill -KILL -u {user}  (exit {k.returncode})")
    return (f"Set a new random password for {user} on {settings.lab_host}, forced a change at next login"
            f"{' and ended its sessions' if k.ok else ''}")


def execute_lab(action: ProposedAction) -> ActionResult:
    now = datetime.now(UTC)
    log: list[str] = []
    try:
        match action.action_type:
            case ActionType.BLOCK_IP:
                detail = _block_ip(action.target, log)
            case ActionType.DISABLE_ACCOUNT:
                detail = _disable_account(action.target, log)
            case ActionType.ISOLATE_HOST:
                detail = _isolate_host(action.target, log)
            case ActionType.KILL_PROCESS:
                detail = _kill_process(action.target, log)
            case ActionType.QUARANTINE_FILE:
                detail = _quarantine_file(action.target, log)
            case ActionType.RESET_PASSWORD:
                detail = _reset_password(action.target, log)
            case ActionType.ESCALATE_TO_ANALYST:
                detail = "Escalated the case to the analyst queue (no lab change)"
            case _:
                detail = "No action taken"
    except (LabUnavailable, RuntimeError, ValueError) as exc:
        return ActionResult(action_type=action.action_type, target=action.target, status=ActionStatus.FAILED,
                            simulated=False, detail=f"Lab action failed: {exc}", executed_at=now, commands=log)
    return ActionResult(action_type=action.action_type, target=action.target, status=ActionStatus.SUCCEEDED,
                        simulated=False, detail=detail, executed_at=now, commands=log)


# ---------- undo (Day 19) ----------

def _must(cmd: list[str], log: list[str]) -> None:
    r = on_target(*cmd)
    _note(log, " ".join(cmd), r)
    if not r.ok:
        raise RuntimeError(r.output.strip() or f"{cmd[0]} failed")


def _unblock_ip(ip: str, log: list[str]) -> str:
    ipaddress.ip_address(ip)
    removed = 0
    while on_target("iptables", "-C", BLOCK_CHAIN, "-s", ip, "-j", "DROP").ok:
        _must(["iptables", "-D", BLOCK_CHAIN, "-s", ip, "-j", "DROP"], log)
        removed += 1
    if not removed:
        return f"{ip} was not blocked any more on {settings.lab_host}; nothing to undo"
    return f"Removed the DROP rule for {ip} from {BLOCK_CHAIN} on {settings.lab_host}"


def _enable_account(user: str, log: list[str]) -> str:
    if not USER_RE.match(user) or not on_target("id", "-u", user).ok:
        raise RuntimeError(f"there is no account {user!r} on {settings.lab_host}")
    _must(["usermod", "-U", user], log)
    return f"Unlocked account {user} on {settings.lab_host} with usermod -U"


def _reconnect_host(host: str, log: list[str]) -> str:
    while on_target("iptables", "-C", "INPUT", "-j", ISOLATE_CHAIN).ok:
        _must(["iptables", "-D", "INPUT", "-j", ISOLATE_CHAIN], log)
    on_target("iptables", "-F", ISOLATE_CHAIN)
    on_target("iptables", "-X", ISOLATE_CHAIN)
    log.append(f"$ iptables -F {ISOLATE_CHAIN}; iptables -X {ISOLATE_CHAIN}")
    return f"Reconnected {host}: removed the isolation chain {ISOLATE_CHAIN}"


def _restore_file(path: str, detail: str, log: list[str]) -> str:
    m = re.search(r"sha256 ([0-9a-f]{64})", detail)
    if not m or not path.startswith(QUARANTINE_FROM) or ".." in path.split("/"):
        raise RuntimeError("the quarantined copy of this file is not known")
    src = f"{QUARANTINE_DIR}/{m.group(1)}"
    if not on_target("test", "-e", src).ok:
        raise RuntimeError(f"{src} is no longer in quarantine")
    if on_target("test", "-e", path).ok:
        raise RuntimeError(f"{path} exists again; not overwriting it")
    _must(["mv", src, path], log)
    _must(["chmod", "644", path], log)  # readable, not runnable: a reviewer re-enables running on purpose
    return f"Restored {path} from {src} on {settings.lab_host} (mode 644: it cannot be run until someone allows it)"


def undo_lab(done: ActionResult) -> ActionResult:
    """Undo a real lab action (only REVERSIBLE_ACTIONS reach here). Every command is kept, like execute_lab."""
    now = datetime.now(UTC)
    log: list[str] = []
    try:
        match done.action_type:
            case ActionType.BLOCK_IP:
                detail = _unblock_ip(done.target or "", log)
            case ActionType.DISABLE_ACCOUNT:
                detail = _enable_account(done.target or "", log)
            case ActionType.ISOLATE_HOST:
                detail = _reconnect_host(done.target or "", log)
            case ActionType.QUARANTINE_FILE:
                detail = _restore_file(done.target or "", done.detail, log)
            case _:
                raise RuntimeError(f"{done.action_type.value} cannot be undone")
    except (LabUnavailable, RuntimeError, ValueError) as exc:
        return ActionResult(action_type=done.action_type, target=done.target, status=ActionStatus.FAILED,
                            simulated=False, detail=f"Undo failed: {exc}", executed_at=now, commands=log)
    return ActionResult(action_type=done.action_type, target=done.target, status=ActionStatus.SUCCEEDED,
                        simulated=False, detail=detail, executed_at=now, commands=log)


# ---------- post-action check ----------

class _Evidence:
    """Builds the check's own evidence records (E90001, E90002, ...)."""

    def __init__(self):
        self.events: list[NormalisedEvent] = []

    def add(self, source: str, event_type: str, outcome: Outcome, message: str, raw: dict,
            ip: str | None = None, user: str | None = None) -> NormalisedEvent:
        e = NormalisedEvent(event_id=f"E{90001 + len(self.events)}", timestamp=datetime.now(UTC), source=source,
                            event_type=event_type, outcome=outcome, source_ip=ip, principal=user,
                            asset_id=settings.lab_host, message=message, raw=raw)
        self.events.append(e)
        return e


def _probe(ip: str | None) -> tuple[str | None, str]:
    """Ask the lab machine that owns `ip` (or the attacker) to try again. Returns (container, output)."""
    machines = {settings.lab_attacker_ip: settings.lab_attacker_container,
                settings.lab_employee_ip: settings.lab_employee_container}
    container = machines.get(ip) if ip else settings.lab_attacker_container
    if not container:
        return None, ""
    return container, run(container, ["/lab/probe.sh"]).output


def _dropped_packets(ip: str) -> int:
    out = on_target("iptables", "-L", BLOCK_CHAIN, "-v", "-n", "-x").output
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[2] == "DROP" and parts[-2] == ip:
            return int(parts[0])
    return 0


def _result(outcome: CheckOutcome, explanation: str, evidence: list[NormalisedEvent]) -> PostActionCheck:
    return PostActionCheck(outcome=outcome, explanation=explanation, evidence_event_ids=[e.event_id for e in evidence],
                           evidence_events=evidence, checked_at=datetime.now(UTC))


def verify_lab(action: ProposedAction, result: ActionResult, wait_seconds: float | None = None) -> PostActionCheck:
    executed_at = result.executed_at
    wait = settings.lab_verify_wait_seconds if wait_seconds is None else wait_seconds
    if action.action_type in (ActionType.ESCALATE_TO_ANALYST, ActionType.NO_ACTION):
        return _result(CheckOutcome.NOT_APPLICABLE, "This action changes no system, so there is nothing to verify", [])
    t = action.target
    ev = _Evidence()
    try:
        if action.action_type == ActionType.BLOCK_IP:
            present = on_target("iptables", "-C", BLOCK_CHAIN, "-s", t, "-j", "DROP").ok
            state = ev.add("lab_system_state", "firewall_rule", Outcome.SUCCESS if present else Outcome.FAILURE,
                           f"DROP rule for {t} in {BLOCK_CHAIN} is {'present' if present else 'MISSING'}",
                           {"command": f"iptables -C {BLOCK_CHAIN} -s {t} -j DROP"}, ip=t)
            container, probe = _probe(t)
            time.sleep(wait)
            later = [e for e in lab_events() if e.timestamp > executed_at and e.source_ip == t]
            packets = _dropped_packets(t)
            dropped = ev.add("lab_firewall", "blocked_connection", Outcome.FAILURE if packets else Outcome.UNKNOWN,
                             f"The firewall has dropped {packets} packets from {t} since the rule was added",
                             {"command": f"iptables -L {BLOCK_CHAIN} -v -n -x", "packets": packets}, ip=t)
            probe_ev = [ev.add("lab_probe", "connection_attempt",
                               Outcome.FAILURE if "PORT_BLOCKED" in probe else Outcome.SUCCESS,
                               f"Test from {container} ({t}) to SSH on {settings.lab_host}: {probe.split()[0] if probe else 'no answer'}",
                               {"output": probe.strip()}, ip=t)] if container else []
            if not present:
                return _result(CheckOutcome.NOT_EFFECTIVE, f"The DROP rule for {t} is not in the firewall", [state])
            if later or (probe_ev and "PORT_OPEN" in probe):
                return _result(CheckOutcome.NOT_EFFECTIVE, f"Traffic from {t} still reached the SSH server after the block",
                               [state, *probe_ev, *later])
            if packets:
                return _result(CheckOutcome.EFFECTIVE, f"The rule is in place, {packets} packets from {t} were dropped "
                               "and nothing from it reached the SSH server afterwards", [state, dropped, *probe_ev])
            return _result(CheckOutcome.INCONCLUSIVE, f"The rule is in place but {t} has not tried again, so it is untested",
                           [state, dropped])

        if action.action_type == ActionType.DISABLE_ACCOUNT:
            status = on_target("passwd", "-S", t).output.split()
            locked = len(status) > 1 and status[1] == "L"
            state = ev.add("lab_system_state", "account_status", Outcome.SUCCESS if locked else Outcome.FAILURE,
                           f"Account {t} is {'locked' if locked else 'NOT locked'} (passwd -S: {' '.join(status[:2])})",
                           {"command": f"passwd -S {t}"}, user=t)
            _, probe = _probe(None)  # the attacker comes back with the password it found, if any
            time.sleep(wait)
            later = [e for e in lab_events() if e.timestamp > executed_at and e.principal == t]
            logins = [e for e in later if e.event_type == "successful_login"]
            denied = [e for e in later if e.event_type in ("failed_login", "login_denied_locked")]
            if not locked:
                return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} is not locked", [state])
            if logins:
                return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} still logged in after being locked", [state, *logins])
            if denied:
                return _result(CheckOutcome.EFFECTIVE, f"{t} is locked and {len(denied)} later login attempt(s) "
                               "for it were refused", [state, *denied])
            return _result(CheckOutcome.INCONCLUSIVE, f"{t} is locked, but nobody has tried to log in as it since",
                           [state])

        if action.action_type == ActionType.ISOLATE_HOST:
            present = on_target("iptables", "-C", "INPUT", "-j", ISOLATE_CHAIN).ok
            state = ev.add("lab_system_state", "firewall_rule", Outcome.SUCCESS if present else Outcome.FAILURE,
                           f"Isolation chain {ISOLATE_CHAIN} is {'active' if present else 'NOT active'}",
                           {"command": f"iptables -C INPUT -j {ISOLATE_CHAIN}"})
            container, probe = _probe(None)
            p = ev.add("lab_probe", "connection_attempt", Outcome.FAILURE if "PORT_BLOCKED" in probe else Outcome.SUCCESS,
                       f"Test from {container} to SSH on {t}: {probe.split()[0] if probe else 'no answer'}",
                       {"output": probe.strip()})
            if present and "PORT_BLOCKED" in probe:
                return _result(CheckOutcome.EFFECTIVE, f"{t} no longer accepts connections", [state, p])
            return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} can still be reached", [state, p])
        if action.action_type == ActionType.KILL_PROCESS:
            time.sleep(wait)
            pids = on_target("pgrep", "-x", t).output.split()
            state = ev.add("lab_system_state", "process_list", Outcome.FAILURE if pids else Outcome.SUCCESS,
                           f"{len(pids)} process(es) named {t} running now" + (f" (pid {', '.join(pids)})" if pids else ""),
                           {"command": f"pgrep -x {t}"})
            stopped = [e for e in lab_events() if e.timestamp >= executed_at - timedelta(seconds=1)
                       and e.process == t and e.event_type == "process_terminated"]
            restarted = [e for e in lab_events() if e.timestamp > executed_at and e.process == t
                         and e.event_type == "process_start"]
            if pids or restarted:
                return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} is running again after it was killed",
                               [state, *restarted])
            return _result(CheckOutcome.EFFECTIVE, f"No {t} process is running and it has not restarted",
                           [state, *stopped])

        if action.action_type == ActionType.QUARANTINE_FILE:
            gone = not on_target("test", "-e", t).ok
            digest = next((w.removeprefix(f"{QUARANTINE_DIR}/").rstrip(";") for w in result.detail.split()
                           if w.startswith(f"{QUARANTINE_DIR}/")), "")
            kept = bool(SHA_RE.match(digest)) and _file_hash(f"{QUARANTINE_DIR}/{digest}") == digest
            still_running = on_target("pgrep", "-f", t).output.split()
            state = ev.add("lab_system_state", "file_status", Outcome.SUCCESS if gone and kept else Outcome.FAILURE,
                           f"{t} is {'gone' if gone else 'STILL THERE'}; quarantine copy "
                           f"{'present with the same sha256' if kept else 'NOT found'}",
                           {"commands": [f"test -e {t}", f"sha256sum {QUARANTINE_DIR}/{digest}"]})
            if not gone or not kept:
                return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} was not moved into quarantine correctly", [state])
            if still_running:
                running = ev.add("lab_system_state", "process_list", Outcome.FAILURE,
                                 f"A program started from {t} is still running (pid {', '.join(still_running)})",
                                 {"command": f"pgrep -f {t}"})
                return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} is in quarantine, but a program started from it "
                               "is still running; kill it as well", [state, running])
            return _result(CheckOutcome.EFFECTIVE, f"{t} is in quarantine (same sha256) and nothing from it is running",
                           [state])

        if action.action_type == ActionType.RESET_PASSWORD:
            must_change = "must be changed" in on_target("chage", "-l", t).output
            state = ev.add("lab_system_state", "account_status", Outcome.SUCCESS if must_change else Outcome.FAILURE,
                           f"{t} {'must' if must_change else 'does NOT have to'} choose a new password at next login",
                           {"command": f"chage -l {t}"}, user=t)
            _probe(None)  # the attacker tries the old (stolen) password again
            time.sleep(wait)
            later = [e for e in lab_events() if e.timestamp > executed_at and e.principal == t]
            logins = [e for e in later if e.event_type == "successful_login"]
            refused = [e for e in later if e.event_type in ("failed_login", "login_denied_locked")]
            if logins:
                return _result(CheckOutcome.NOT_EFFECTIVE, f"Someone still logged in as {t} after the reset",
                               [state, *logins])
            if refused and must_change:
                return _result(CheckOutcome.EFFECTIVE, f"The old password for {t} no longer works: {len(refused)} "
                               "later attempt(s) were refused", [state, *refused])
            return _result(CheckOutcome.INCONCLUSIVE, "The password was changed, but nobody has tried the old one since",
                           [state])
    except (LabUnavailable, RuntimeError) as exc:
        return _result(CheckOutcome.INCONCLUSIVE, f"The post-action check could not reach the lab: {exc}", ev.events)
    return _result(CheckOutcome.NOT_APPLICABLE, "Nothing to verify", [])


# ---------- reset ----------

def reset_lab() -> list[str]:
    """Undo every CyberTrace change and clear the log, so a demo can start again."""
    done = []
    for chain in (BLOCK_CHAIN, ISOLATE_CHAIN):
        while on_target("iptables", "-D", "INPUT", "-j", chain).ok:
            pass
        on_target("iptables", "-F", chain)
        on_target("iptables", "-X", chain)
        done.append(f"removed firewall chain {chain}")
    for user in settings.lab_users:
        on_target("usermod", "-U", user)
        done.append(f"unlocked {user}")
    for name in ("kworkerd",):  # the lab's fake miner
        on_target("pkill", "-KILL", "-x", name)
    on_target("rm", "-rf", "/tmp/.cache", QUARANTINE_DIR)
    done.append("removed the planted program and the quarantine folder")
    # Put the lab passwords back (a reset_password action changes them).
    on_target("sh", "-c", "printf 'alice:sunshine1\\nbob:Lab-Only-7f3k9Q\\n' | chpasswd")
    done.append("restored the lab passwords")
    on_target("sh", "-c", ": > /var/log/auth.log; : > /var/log/lab-sensor.log")
    done.append("cleared /var/log/auth.log and /var/log/lab-sensor.log")
    run(settings.lab_attacker_container, ["rm", "-f", "/tmp/found_password"])
    try:  # Day 17: the optional Wazuh manager keeps its own copy of the alerts
        if run(settings.wazuh_container, ["sh", "-c", ": > /var/ossec/logs/alerts/alerts.json"]).ok:
            done.append("cleared Wazuh's alerts.json")
    except LabUnavailable:
        pass  # Wazuh is not running: nothing to clear
    return done


def lab_state() -> dict:
    """What CyberTrace has changed on the lab server right now."""
    blocked = [line.split()[3] for line in on_target("iptables", "-S", BLOCK_CHAIN).output.splitlines()
               if line.startswith(f"-A {BLOCK_CHAIN} -s")]
    locked = [u for u in settings.lab_users
              if (s := on_target("passwd", "-S", u).output.split()) and len(s) > 1 and s[1] == "L"]
    isolated = on_target("iptables", "-C", "INPUT", "-j", ISOLATE_CHAIN).ok
    q = on_target("ls", QUARANTINE_DIR)
    quarantined = q.output.split() if q.ok else []
    return {"blocked_ips": [b.removesuffix("/32") for b in blocked], "locked_accounts": locked, "isolated": isolated,
            "quarantined_files": quarantined}
