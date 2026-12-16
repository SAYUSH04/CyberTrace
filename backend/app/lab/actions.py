"""Real response actions inside the lab, and a real post-action check.

Only the lab server (ct-lab-target) is ever changed, and only through these
fixed commands; the target comes from the approved proposal and has already
passed the backend policy check. Every command and its output is kept in the
result so the audit log shows exactly what ran.

    block_ip         iptables: DROP everything from the IP (chain CT-BLOCK)
    disable_account  usermod -L (lock the password) + end the user's running sessions
    isolate_host     iptables: DROP all traffic except loopback (chain CT-ISOLATE)

The post-action check looks at three kinds of evidence:
    1. system state  - is the rule / lock really there?
    2. a probe       - the lab machine with that IP tries again (port, and the stolen password if it has one)
    3. auth.log      - did anything from the IP / for the user reach sshd after the action?
"""

import ipaddress
import re
import time
from datetime import UTC, datetime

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
            case ActionType.ESCALATE_TO_ANALYST:
                detail = "Escalated the case to the analyst queue (no lab change)"
            case _:
                detail = "No action taken"
    except (LabUnavailable, RuntimeError, ValueError) as exc:
        return ActionResult(action_type=action.action_type, target=action.target, status=ActionStatus.FAILED,
                            simulated=False, detail=f"Lab action failed: {exc}", executed_at=now, commands=log)
    return ActionResult(action_type=action.action_type, target=action.target, status=ActionStatus.SUCCEEDED,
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


def verify_lab(action: ProposedAction, executed_at: datetime, wait_seconds: float | None = None) -> PostActionCheck:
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
            time.sleep(settings.lab_verify_wait_seconds if wait_seconds is None else wait_seconds)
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
            time.sleep(settings.lab_verify_wait_seconds if wait_seconds is None else wait_seconds)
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
    on_target("sh", "-c", ": > /var/log/auth.log")
    done.append("cleared /var/log/auth.log")
    run(settings.lab_attacker_container, ["rm", "-f", "/tmp/found_password"])
    return done


def lab_state() -> dict:
    """What CyberTrace has changed on the lab server right now."""
    blocked = [line.split()[3] for line in on_target("iptables", "-S", BLOCK_CHAIN).output.splitlines()
               if line.startswith(f"-A {BLOCK_CHAIN} -s")]
    locked = [u for u in settings.lab_users
              if (s := on_target("passwd", "-S", u).output.split()) and len(s) > 1 and s[1] == "L"]
    isolated = on_target("iptables", "-C", "INPUT", "-j", ISOLATE_CHAIN).ok
    return {"blocked_ips": [b.removesuffix("/32") for b in blocked], "locked_accounts": locked, "isolated": isolated}
