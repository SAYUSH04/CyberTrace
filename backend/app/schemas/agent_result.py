"""What the single MVP agent must return.

The LLM is asked to answer in exactly this shape (structured output), and
the answer is validated with these models before anything uses it.
Every claim cites event IDs so code can check the evidence exists.
"""

from datetime import datetime
from enum import Enum

from pydantic import Field, model_validator

from .common import Entities, Severity, StrictModel


class ClaimType(str, Enum):
    OBSERVATION = "observation"  # directly seen in a log, e.g. "5 failed logins"
    INFERENCE = "inference"  # a conclusion, e.g. "the password may have been guessed"
    RECOMMENDATION = "recommendation"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Claim(StrictModel):
    claim_id: str = Field(min_length=1, description="e.g. C1")
    statement: str = Field(min_length=1)
    claim_type: ClaimType = Field(description="observation = seen in a cited record (needs evidence_event_ids); "
                                  "inference = a conclusion; recommendation = what to do")
    evidence_event_ids: list[str] = Field(default_factory=list, description="Events that support the claim")
    contradicting_event_ids: list[str] = Field(default_factory=list, description="Events that weaken it")

    @model_validator(mode="after")
    def _observations_need_evidence(self) -> "Claim":
        if self.claim_type == ClaimType.OBSERVATION and not self.evidence_event_ids:
            # Day 13: say how to fix it; the first live evaluation lost 5 runs to this error.
            raise ValueError(f"observation {self.claim_id} must cite at least one event ID: add the IDs of the "
                             "records that show it, or make it an inference, or move missing information to unknowns")
        return self


class TimelineEntry(StrictModel):
    timestamp: datetime
    event_id: str
    description: str


class ActionType(str, Enum):
    BLOCK_IP = "block_ip"
    DISABLE_ACCOUNT = "disable_account"
    ISOLATE_HOST = "isolate_host"
    # Day 15
    KILL_PROCESS = "kill_process"  # target: process name, e.g. xmrig
    QUARANTINE_FILE = "quarantine_file"  # target: full file path
    RESET_PASSWORD = "reset_password"  # target: user; sets a random password and forces a change
    ESCALATE_TO_ANALYST = "escalate_to_analyst"
    NO_ACTION = "no_action"


ACTIONS_WITHOUT_TARGET = {ActionType.ESCALATE_TO_ANALYST, ActionType.NO_ACTION}


class ProposedAction(StrictModel):
    action_type: ActionType
    target: str | None = Field(default=None, description="IP, account, host, process name or file path the action applies to")
    reason: str = Field(min_length=1)
    expected_benefit: str = Field(min_length=1)
    possible_impact: str = Field(min_length=1, description="What could go wrong for normal operations")
    reversible: bool

    @model_validator(mode="after")
    def _target_when_needed(self) -> "ProposedAction":
        if self.action_type not in ACTIONS_WITHOUT_TARGET and not self.target:
            raise ValueError(f"{self.action_type.value} needs a target")
        return self


class AgentResult(StrictModel):
    alert_category: str = Field(min_length=1, description="e.g. Suspicious authentication activity")
    severity: Severity
    confidence: Confidence
    confidence_reason: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    affected_entities: Entities
    timeline: list[TimelineEntry] = Field(default_factory=list)
    claims: list[Claim] = Field(min_length=1)
    unknowns: list[str] = Field(default_factory=list, description="What is still missing or unclear")
    proposed_action: ProposedAction

    def cited_event_ids(self) -> set[str]:
        """Every event ID the agent refers to, for the evidence check."""
        ids = {entry.event_id for entry in self.timeline}
        for claim in self.claims:
            ids.update(claim.evidence_event_ids)
            ids.update(claim.contradicting_event_ids)
        return ids
