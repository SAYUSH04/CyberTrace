"""Results of the response stage: policy check, simulated action, post-action check."""

from datetime import datetime
from enum import Enum

from pydantic import Field

from .agent_result import ActionType
from .common import StrictModel
from .event import NormalisedEvent


class PolicyDecision(StrictModel):
    allowed: bool
    reason: str


class ActionStatus(str, Enum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    RECOMMENDED = "recommended"  # Day 24: real machine; CyberTrace showed the commands and changed nothing


class ActionResult(StrictModel):
    action_type: ActionType
    target: str | None
    status: ActionStatus
    simulated: bool = True  # False only for real changes inside the Docker lab (Day 14)
    detail: str
    executed_at: datetime
    executed_on: str | None = Field(default=None, description="Day 27: the laptop (Wazuh agent) a real action ran on")
    commands: list[str] = Field(default_factory=list, description="Lab: each command run and its output. "
                                "Real machines (Day 24): the commands a person should run; none were run")


# Day 19: actions a reviewer can undo (e.g. after a false positive). Killing a process or setting a
# new password cannot be undone: the process is gone and the old password is not kept.
REVERSIBLE_ACTIONS = {ActionType.BLOCK_IP, ActionType.DISABLE_ACCOUNT, ActionType.ISOLATE_HOST,
                      ActionType.QUARANTINE_FILE}


class Rollback(StrictModel):
    """Day 19: a reviewer undid the case's action."""

    reviewer: str
    reason: str
    result: ActionResult  # what the undo ran (lab: each command), and whether it worked
    rolled_back_at: datetime


class CheckOutcome(str, Enum):
    EFFECTIVE = "effective"  # later events show the action working
    NOT_EFFECTIVE = "not_effective"  # the activity continued: escalate
    INCONCLUSIVE = "inconclusive"  # no later activity either way
    NOT_APPLICABLE = "not_applicable"  # nothing to verify (escalate / no action)


class PostActionCheck(StrictModel):
    outcome: CheckOutcome
    explanation: str
    evidence_event_ids: list[str] = Field(default_factory=list)
    evidence_events: list[NormalisedEvent] = Field(default_factory=list, description="Copies of those events, kept with the case")
    checked_at: datetime
