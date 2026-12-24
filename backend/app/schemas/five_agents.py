"""Phase 3: what each of the five agents returns, and the trace kept on the case.

The agents never chat with each other. Each one gets structured data from the earlier ones
and returns only its own shape below. Things code already knows are left out on purpose, so an
agent cannot get them wrong: claim IDs and claim types (added by code), timeline times (copied
from the event), failed lookups and missing log sources (listed as unknown by code).

The coordinator (agents/five.py) turns the five answers into the same AgentResult the single
agent returns, so the evidence check, approval, response and dashboard work the same in both modes.
"""

from enum import Enum

from pydantic import Field

from .agent_result import ClaimType, Confidence, ProposedAction
from .common import Entities, Severity, StrictModel


class Finding(StrictModel):
    """One statement and the records behind it. Code gives it an ID and a type (see to_claims)."""

    statement: str = Field(min_length=1)
    evidence_event_ids: list[str] = Field(description="IDs of the records that support it, e.g. E101 or T1; at least one")
    contradicting_event_ids: list[str] = Field(default_factory=list, description="IDs of records that weaken it")


class TimelineItem(StrictModel):
    event_id: str
    description: str = Field(min_length=1)


class TriageResult(StrictModel):
    """Agent 1. Sees only the alert."""

    alert_category: str = Field(min_length=1, description="e.g. Suspicious authentication activity")
    preliminary_severity: Severity
    entities_of_interest: Entities
    missing_context: list[str] = Field(default_factory=list, description="What the alert does not say")
    questions: list[str] = Field(min_length=1, description="What the investigation must find out")


class InvestigationResult(StrictModel):
    """Agent 2. Only facts seen in the records, and what could not be seen."""

    observations: list[Finding] = Field(min_length=1)
    unknowns: list[str] = Field(default_factory=list)


class CorrelationResult(StrictModel):
    """Agent 3. The timeline, and hypotheses that link the observations."""

    timeline: list[TimelineItem] = Field(default_factory=list)
    inferences: list[Finding] = Field(default_factory=list)
    affected_entities: Entities


class ClaimStatus(str, Enum):
    VERIFIED = "verified"
    PARTIALLY_SUPPORTED = "partially_supported"
    UNSUPPORTED = "unsupported"
    CONTRADICTED = "contradicted"
    INSUFFICIENT = "insufficient_evidence"


# Claims with these verdicts never reach the report.
REJECTED = {ClaimStatus.UNSUPPORTED, ClaimStatus.CONTRADICTED}


class ClaimReview(StrictModel):
    claim_id: str
    status: ClaimStatus
    reason: str = Field(min_length=1)


class VerifierResult(StrictModel):
    """Agent 4 (its AI half; the other half is the code checks in evidence/check.py)."""

    reviews: list[ClaimReview]


class ReportingResult(StrictModel):
    """Agent 5. Writes the report from the claims that survived the Verifier."""

    summary: str = Field(min_length=1)
    severity: Severity = Field(description="Final severity, from the verified claims")
    confidence: Confidence
    confidence_reason: str = Field(min_length=1)
    recommendations: list[Finding] = Field(default_factory=list)
    extra_unknowns: list[str] = Field(default_factory=list)
    proposed_action: ProposedAction


# ---------- kept on the case ----------

class ClaimVerdict(StrictModel):
    claim_id: str
    claim_type: ClaimType
    statement: str
    evidence_event_ids: list[str] = Field(default_factory=list)
    status: ClaimStatus
    decided_by: str = Field(description='"code" (a fixed check failed) or "verifier" (the Verifier agent)')
    reason: str
    round: int = 1


class StageRecord(StrictModel):
    """One agent doing its job once."""

    agent: str
    round: int = 1
    llm_calls: int
    seconds: float
    errors: list[str] = Field(default_factory=list, description="Invalid answers that had to be asked again")


class FiveAgentTrace(StrictModel):
    """What each agent did, for the reviewer and the audit log."""

    triage: TriageResult
    stages: list[StageRecord]
    verdicts: list[ClaimVerdict] = Field(description="The last verdict on every claim that was in the final round")
    rejected: list[ClaimVerdict] = Field(default_factory=list,
                                         description="Every claim rejected in any round, so nothing is hidden")
    code_fixes: list[str] = Field(default_factory=list, description="Smaller things code removed or added")

    @property
    def llm_calls(self) -> int:
        return sum(s.llm_calls for s in self.stages)
