"""Results of the response stage: policy check, simulated action, post-action check."""

from datetime import datetime
from enum import Enum

from pydantic import Field

from .agent_result import ActionType
from .common import StrictModel


class PolicyDecision(StrictModel):
    allowed: bool
    reason: str


class ActionStatus(str, Enum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class ActionResult(StrictModel):
    action_type: ActionType
    target: str | None
    status: ActionStatus
    simulated: bool = True  # the MVP never touches real systems
    detail: str
    executed_at: datetime


class CheckOutcome(str, Enum):
    EFFECTIVE = "effective"  # later events show the action working
    NOT_EFFECTIVE = "not_effective"  # the activity continued: escalate
    INCONCLUSIVE = "inconclusive"  # no later activity either way
    NOT_APPLICABLE = "not_applicable"  # nothing to verify (escalate / no action)


class PostActionCheck(StrictModel):
    outcome: CheckOutcome
    explanation: str
    evidence_event_ids: list[str] = Field(default_factory=list)
    checked_at: datetime
