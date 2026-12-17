"""Phase 3: what each of the five agents returns, and the trace kept on the case.

The agents talk only through these shapes (shared state): each one reads the
evidence plus the earlier agents' outputs, and writes only its own result.
The Reporting step assembles the same AgentResult the single agent returns,
so the evidence check, approval flow, response and dashboard stay unchanged.
"""

from enum import Enum

from pydantic import Field, model_validator

from .agent_result import Claim, ClaimType, Confidence, ProposedAction, TimelineEntry
from .common import Entities, Severity, StrictModel


def _all_of_type(claims: list[Claim], kind: ClaimType, what: str) -> None:
    wrong = [c.claim_id for c in claims if c.claim_type != kind]
    if wrong:
        raise ValueError(f"{what} must all have claim_type '{kind.value}'; wrong: {', '.join(wrong)}")


class TriageResult(StrictModel):
    """Agent 1: what kind of alert this is and what the investigation must answer. Sees only the alert."""

    alert_category: str = Field(min_length=1)
    severity: Severity
    entities_of_interest: Entities
    questions: list[str] = Field(min_length=1, description="What the investigation must find out")


class InvestigationResult(StrictModel):
    """Agent 2: only facts seen in the records (observations), and what could not be seen."""

    observations: list[Claim] = Field(min_length=1)
    unknowns: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _only_observations(self) -> "InvestigationResult":
        _all_of_type(self.observations, ClaimType.OBSERVATION, "observations")
        return self


class CorrelationResult(StrictModel):
    """Agent 3: the timeline, and inferences that link observations."""

    timeline: list[TimelineEntry] = Field(default_factory=list)
    inferences: list[Claim] = Field(default_factory=list)
    affected_entities: Entities

    @model_validator(mode="after")
    def _only_inferences(self) -> "CorrelationResult":
        _all_of_type(self.inferences, ClaimType.INFERENCE, "inferences")
        return self


class ClaimStatus(str, Enum):
    VERIFIED = "verified"
    PARTIALLY_SUPPORTED = "partially_supported"
    UNSUPPORTED = "unsupported"
    CONTRADICTED = "contradicted"
    INSUFFICIENT = "insufficient"  # the evidence needed to judge it is missing or failed


REJECTED = {ClaimStatus.UNSUPPORTED, ClaimStatus.CONTRADICTED}


class ClaimReview(StrictModel):
    claim_id: str
    status: ClaimStatus
    reason: str = Field(min_length=1)


class VerifierResult(StrictModel):
    """Agent 4 (LLM part): one review per observation and inference."""

    reviews: list[ClaimReview]


class ReportingResult(StrictModel):
    """Agent 5: the summary, recommendations and the one proposed action, from verified claims only."""

    summary: str = Field(min_length=1)
    confidence: Confidence
    confidence_reason: str = Field(min_length=1)
    recommendations: list[Claim] = Field(default_factory=list)
    extra_unknowns: list[str] = Field(default_factory=list)
    proposed_action: ProposedAction

    @model_validator(mode="after")
    def _only_recommendations(self) -> "ReportingResult":
        _all_of_type(self.recommendations, ClaimType.RECOMMENDATION, "recommendations")
        return self


class ClaimVerdict(StrictModel):
    """The final verdict on one claim: code checks first, then the Verifier's review."""

    claim_id: str
    status: ClaimStatus
    decided_by: str  # "code" (a deterministic check failed) or "verifier"
    reason: str
    round: int = 1


class StageRecord(StrictModel):
    agent: str
    round: int = 1
    attempts: int = 1
    errors: list[str] = Field(default_factory=list)


class MultiAgentTrace(StrictModel):
    triage: TriageResult
    investigation: InvestigationResult
    correlation: CorrelationResult
    verdicts: list[ClaimVerdict]
    reporting: ReportingResult
    dropped_claim_ids: list[str] = Field(default_factory=list, description="Rejected by the Verifier, left out of the report")
    rounds: int = 1  # 2 = the Verifier sent the case back to Investigation once
    llm_calls: int
    stages: list[StageRecord] = Field(default_factory=list)
