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
