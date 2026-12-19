"""Simulated response actions. Nothing here touches a real system.

A scenario can force an action to fail by listing it in simulation.json:
{"fail_actions": ["block_ip"]}  (used for scenario G later).
"""

import json
from datetime import UTC, datetime

from ..config import settings
from ..schemas import ActionResult, ActionStatus, ActionType, ProposedAction

DESCRIPTIONS = {
    ActionType.BLOCK_IP: "Added firewall rule CT-BLOCK-{t} denying all traffic from {t} (simulated)",
    ActionType.DISABLE_ACCOUNT: "Disabled account {t} and ended its sessions (simulated)",
    ActionType.ISOLATE_HOST: "Isolated host {t} from the network except the security tools (simulated)",
    ActionType.KILL_PROCESS: "Killed every running {t} process on the host (simulated)",
    ActionType.QUARANTINE_FILE: "Moved {t} to quarantine and recorded its hash (simulated)",
    ActionType.RESET_PASSWORD: "Set a new random password for {t}, forced a change at next login and ended its sessions (simulated)",
    ActionType.ESCALATE_TO_ANALYST: "Escalated the case to the analyst queue (simulated)",
    ActionType.NO_ACTION: "No action taken",
}


def _forced_failures(scenario: str) -> set[str]:
    path = settings.scenarios_dir / scenario / "simulation.json"
    if not path.exists():
        return set()
    return set(json.loads(path.read_text(encoding="utf-8")).get("fail_actions", []))


def execute_simulated(action: ProposedAction, scenario: str) -> ActionResult:
    now = datetime.now(UTC)
    if action.action_type.value in _forced_failures(scenario):
        return ActionResult(action_type=action.action_type, target=action.target, status=ActionStatus.FAILED,
                            detail="Simulated failure: the firewall/identity system rejected the change",
                            executed_at=now)
    return ActionResult(action_type=action.action_type, target=action.target, status=ActionStatus.SUCCEEDED,
                        detail=DESCRIPTIONS[action.action_type].format(t=action.target), executed_at=now)


UNDO_DESCRIPTIONS = {
    ActionType.BLOCK_IP: "Removed firewall rule CT-BLOCK-{t}; traffic from {t} is allowed again (simulated)",
    ActionType.DISABLE_ACCOUNT: "Re-enabled account {t} (simulated)",
    ActionType.ISOLATE_HOST: "Reconnected host {t} to the network (simulated)",
    ActionType.QUARANTINE_FILE: "Restored {t} from quarantine (simulated)",
}


def undo_simulated(done: ActionResult) -> ActionResult:
    """Day 19: undo a simulated action (only REVERSIBLE_ACTIONS reach here)."""
    return ActionResult(action_type=done.action_type, target=done.target, status=ActionStatus.SUCCEEDED,
                        detail=UNDO_DESCRIPTIONS[done.action_type].format(t=done.target),
                        executed_at=datetime.now(UTC))


# ---------- Day 24: real machines (team laptops with a Wazuh agent) ----------
# CyberTrace never changes a real machine. An approved action on one is RECOMMENDED: the case shows the exact
# commands, and the machine's owner (or an administrator) runs them and confirms.
WINDOWS_COMMANDS = {
    ActionType.BLOCK_IP: ['New-NetFirewallRule -DisplayName "CyberTrace block {t}" -Direction Inbound -RemoteAddress {t} '
                          "-Action Block",
                          'New-NetFirewallRule -DisplayName "CyberTrace block {t} out" -Direction Outbound '
                          "-RemoteAddress {t} -Action Block"],
    ActionType.DISABLE_ACCOUNT: ['Disable-LocalUser -Name "{t}"', 'quser   # then: logoff <session id> for any session of {t}'],
    ActionType.RESET_PASSWORD: ['net user "{t}" *   # type a new password', 'net user "{t}" /logonpasswordchg:yes'],
    ActionType.KILL_PROCESS: ['Stop-Process -Name "{t}" -Force'],
    ActionType.QUARANTINE_FILE: ['New-Item -ItemType Directory -Force C:\\CyberTrace-Quarantine',
                                 'Get-FileHash -Algorithm SHA256 -LiteralPath "{t}"',
                                 'Move-Item -LiteralPath "{t}" -Destination C:\\CyberTrace-Quarantine\\',
                                 'Start-MpScan -ScanType QuickScan'],
    ActionType.ISOLATE_HOST: ["Get-NetAdapter | Disable-NetAdapter -Confirm:$false   # unplugs the laptop from "
                              "every network; only do this in front of it"],
}
LINUX_COMMANDS = {
    ActionType.BLOCK_IP: ["sudo iptables -I INPUT -s {t} -j DROP -m comment --comment CT-BLOCK-{t}"],
    ActionType.DISABLE_ACCOUNT: ["sudo usermod --lock --expiredate 1 {t}", "sudo pkill -KILL -u {t}"],
    ActionType.RESET_PASSWORD: ["sudo passwd {t}", "sudo chage -d 0 {t}"],
    ActionType.KILL_PROCESS: ["sudo pkill -KILL -x {t}"],
    ActionType.QUARANTINE_FILE: ["sudo mkdir -p /var/quarantine", "sha256sum '{t}'", "sudo mv '{t}' /var/quarantine/",
                                 "sudo chmod 000 /var/quarantine/*"],
    ActionType.ISOLATE_HOST: ["sudo nmcli networking off   # only in front of the machine"],
}


def recommend_on_real_host(action: ProposedAction, host: str | None, host_os: str) -> ActionResult:
    """Day 24: the commands for a real machine, not run. Escalation and no-action need no commands."""
    table = WINDOWS_COMMANDS if host_os == "windows" else LINUX_COMMANDS
    shell = "an administrator PowerShell" if host_os == "windows" else "a root shell"
    commands = [c.format(t=action.target) for c in table.get(action.action_type, [])]
    return ActionResult(action_type=action.action_type, target=action.target, status=ActionStatus.RECOMMENDED,
                        simulated=True, commands=commands, executed_at=datetime.now(UTC),
                        detail=f"Not run: {host or 'this host'} is a real machine, so CyberTrace only recommends. "
                               f"Run these commands in {shell} on {host or 'it'}, then mark the case as done.")


REAL_HOST_ACTIONS = set(WINDOWS_COMMANDS)  # escalation and no action go the normal way
