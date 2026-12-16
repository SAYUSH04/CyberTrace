"""A human reviewer's decision on a proposed action.

Approval is bound to one exact action and target (section 9.3):
if they differ from what was proposed, the decision is refused.
"""

from datetime import datetime
from enum import Enum

from pydantic import Field

from .agent_result import ActionType, ProposedAction
from .common import StrictModel


class DecisionType(str, Enum):
    APPROVE = "approve"  # run the exact proposed action (simulated)
    REJECT = "reject"  # run nothing, close the case
    REQUEST_MORE_EVIDENCE = "request_more_evidence"  # re-analyse with the reviewer's question; run nothing
    ESCALATE = "escalate"  # hand to a senior analyst; run nothing


class DecisionIn(StrictModel):
    """Body of POST /api/cases/{case_id}/decision."""

    decision: DecisionType
    reviewer: str = Field(min_length=1)
    reason: str = Field(min_length=1, description="Why the reviewer decided this")
    action_type: ActionType = Field(description="Must equal the proposed action")
    target: str | None = Field(default=None, description="Must equal the proposed target")
    report_version: int = Field(ge=1, description="The report the reviewer read; must be the case's current "
                                                  "report_version, so a decision never applies to a newer report "
                                                  "the reviewer has not seen")

    def matches(self, proposed: ProposedAction) -> bool:
        return self.action_type == proposed.action_type and self.target == proposed.target


class Decision(DecisionIn):
    """A stored decision."""

    case_id: str
    decided_at: datetime
