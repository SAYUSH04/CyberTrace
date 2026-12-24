"""An investigation case and the states it moves through."""

from datetime import datetime
from enum import Enum

from pydantic import Field

from .agent_result import AgentResult
from .alert import AlertIn
from .attack import AttackTechnique
from .common import StrictModel
from .decision import Decision
from .five_agents import FiveAgentTrace
from .intel import IntelResult
from .response import ActionResult, PolicyDecision, PostActionCheck, Rollback


class CaseStatus(str, Enum):
    RECEIVED = "RECEIVED"  # alert stored
    ANALYSING = "ANALYSING"  # logs fetched, agent running
    NEEDS_REVIEW = "NEEDS_REVIEW"  # report ready, waiting for a human
    APPROVED = "APPROVED"  # human approved the exact action
    REJECTED = "REJECTED"  # human rejected: nothing is executed
    ACTION_EXECUTED = "ACTION_EXECUTED"  # simulated action ran
    ESCALATED = "ESCALATED"  # a reviewer escalated, or the action failed/did not work: an analyst must take over
    CLOSED = "CLOSED"  # post-action check done, or rejected case closed
    FAILED = "FAILED"  # a stage failed; see the audit log


# Which status may follow which. Anything else is a bug and is refused.
ALLOWED_TRANSITIONS: dict[CaseStatus, set[CaseStatus]] = {
    CaseStatus.RECEIVED: {CaseStatus.ANALYSING, CaseStatus.FAILED},
    CaseStatus.ANALYSING: {CaseStatus.NEEDS_REVIEW, CaseStatus.FAILED},
    # Day 8: a reviewer can also escalate, or send the case back for more analysis (section 9.2).
    CaseStatus.NEEDS_REVIEW: {CaseStatus.APPROVED, CaseStatus.REJECTED, CaseStatus.ESCALATED, CaseStatus.ANALYSING},
    CaseStatus.APPROVED: {CaseStatus.ACTION_EXECUTED, CaseStatus.ESCALATED},
    CaseStatus.REJECTED: {CaseStatus.CLOSED},
    CaseStatus.ACTION_EXECUTED: {CaseStatus.CLOSED, CaseStatus.ESCALATED},
    CaseStatus.ESCALATED: set(),
    CaseStatus.CLOSED: set(),
    CaseStatus.FAILED: {CaseStatus.ANALYSING},  # allow a retry
}


def can_transition(current: CaseStatus, new: CaseStatus) -> bool:
    return new in ALLOWED_TRANSITIONS[current]


class EvidenceCheck(StrictModel):
    """Result of the deterministic check on the agent's cited event IDs."""

    valid: bool
    cited_event_ids: list[str]
    missing_event_ids: list[str] = Field(default_factory=list, description="Cited but not found: possible hallucination")
    problems: list[str] = Field(default_factory=list, description="Every failed check, in plain words")
    warnings: list[str] = Field(default_factory=list,
                                description="Things the reviewer should notice; they do not block approval")
    flagged_claim_ids: list[str] = Field(default_factory=list, description="Claims with at least one problem")


class ReportVersion(StrictModel):
    """An earlier report, kept when the agent writes a new one (Day 11)."""

    version: int
    agent_result: AgentResult
    agent_model: str | None = None
    evidence_check: EvidenceCheck | None = None
    policy_precheck: PolicyDecision | None = None
    created_at: datetime
    replaced_because: str = Field(description="e.g. the reviewer's request for more evidence")


class Case(StrictModel):
    case_id: str
    status: CaseStatus
    alert: AlertIn
    log_source: str = Field(description="Where related logs are searched; in the MVP a scenario folder name")
    related_event_ids: list[str] = Field(default_factory=list)
    unavailable_sources: dict[str, str] = Field(default_factory=dict,
                                                description="Log sources that could not be searched, and why")
    threat_intel: list[IntelResult] = Field(default_factory=list)
    # Day 16: ATT&CK techniques matched by code rules, each with the events that matched
    attack_techniques: list[AttackTechnique] = Field(default_factory=list)
    agent_result: AgentResult | None = None
    agent_model: str | None = None
    evidence_check: EvidenceCheck | None = None
    agent_trace: FiveAgentTrace | None = Field(default=None, description="Phase 3: what each agent did "
                                                                         "(AGENT_MODE=five); None for the single agent")
    report_version: int = Field(default=0, description="1 for the first report, +1 each time the agent re-analyses")
    report_created_at: datetime | None = None
    policy_precheck: PolicyDecision | None = Field(
        default=None, description="Policy checked as soon as the report is ready, so the reviewer sees a refusal "
                                  "before approving. Checked again right before execution (policy).")
    report_history: list[ReportVersion] = Field(default_factory=list, description="Earlier reports, oldest first")
    decision: Decision | None = None
    policy: PolicyDecision | None = None
    action_result: ActionResult | None = None
    post_action_check: PostActionCheck | None = None
    rollback: Rollback | None = Field(default=None, description="Day 19: the action was undone by a reviewer")
    # Day 28: real data
    origin: str | None = Field(default=None, description="real, lab or practice; set by the repository (origin.py)")
    evidence_scope: dict | None = Field(default=None, description="Set when more events matched than the agent was "
                                                                  "given: exact totals, counted by code")
    history: dict | None = Field(default=None, description="What CyberTrace already knew about these users, hosts and IPs")
    code_fixes: list[str] = Field(default_factory=list, description="Mistakes in the AI's answer that code corrected")
    error: str | None = Field(default=None, description="Why the case FAILED, in plain words")
    created_at: datetime
    updated_at: datetime
