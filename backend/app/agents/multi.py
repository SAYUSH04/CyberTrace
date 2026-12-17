"""Phase 3: the five-agent workflow (AGENT_MODE=multi).

    Triage -> Investigation -> Correlation -> Verifier --(rejected claims, once)--> Investigation ...
                                                  \\-> Reporting -> AgentResult

Returns the same AgentRun as the single agent (plus a trace), so the pipeline's
evidence check, retry, policy pre-check, approval and response are unchanged.
At most 8 LLM calls without invalid-JSON retries: triage 1, investigation 2,
correlation 2, verifier 2, reporting 1.
"""

from dataclasses import dataclass, field

from ..llm import LLMClient
from ..schemas import AgentResult
from ..schemas.multi_agent import REJECTED, ClaimVerdict, MultiAgentTrace, StageRecord
from .base import StageRun
from .correlation import run_correlation
from .investigation import run_investigation
from .reporting import run_reporting
from .single.agent import AgentInput, AgentRun, Attempt
from .triage import run_triage
from .verifier import verify_claims

MAX_ROUNDS = 2


@dataclass
class MultiAgentRun(AgentRun):
    trace: MultiAgentTrace | None = None
    attempts: list[Attempt] = field(default_factory=list)


def _record(stages: list[StageRecord], agent: str, run: StageRun, round_: int) -> None:
    stages.append(StageRecord(agent=agent, round=round_, attempts=len(run.attempts),
                              errors=[a.error for a in run.attempts if a.error]))


def _feedback(verdicts: list[ClaimVerdict]) -> str:
    return "\n".join(f"- claim {v.claim_id} was judged {v.status.value} ({v.decided_by}): {v.reason}"
                     for v in verdicts if v.status in REJECTED)


def run_multi(llm: LLMClient, data: AgentInput, feedback: str | None = None,
              reviewer_request: str | None = None) -> MultiAgentRun:
    stages: list[StageRecord] = []
    attempts: list[Attempt] = []

    def stage(agent: str, run: StageRun, round_: int = 1) -> StageRun:
        _record(stages, agent, run, round_)
        attempts.extend(run.attempts)
        return run

    triage = stage("triage", run_triage(llm, data)).result
    round_feedback = feedback  # problems from the pipeline's evidence check, if this is its retry
    for round_ in range(1, MAX_ROUNDS + 1):
        investigation = stage("investigation", run_investigation(llm, data, triage, round_feedback, reviewer_request),
                              round_).result
        correlation = stage("correlation", run_correlation(llm, data, triage, investigation, round_feedback),
                            round_).result
        claims = [*investigation.observations, *correlation.inferences]
        verdicts, vrun = verify_claims(llm, data, claims, round_)
        stage("verifier", vrun, round_)
        rejected = [v for v in verdicts if v.status in REJECTED]
        if not rejected or round_ == MAX_ROUNDS:
            break
        round_feedback = "\n".join(filter(None, [feedback, _feedback(verdicts)]))  # the one loop back

    by_status = {v.claim_id: v for v in verdicts}
    kept = [c for c in claims if by_status[c.claim_id].status not in REJECTED]
    dropped = [c.claim_id for c in claims if by_status[c.claim_id].status in REJECTED]
    earlier = {"triage": triage.model_dump(mode="json"),
               "verified_claims": [{**c.model_dump(mode="json"), "verdict": by_status[c.claim_id].status.value}
                                   for c in kept],
               "timeline": [t.model_dump(mode="json") for t in correlation.timeline],
               "unknowns": investigation.unknowns}
    reporting = stage("reporting", run_reporting(llm, data, earlier, feedback, reviewer_request)).result

    result = AgentResult(
        alert_category=triage.alert_category, severity=triage.severity, confidence=reporting.confidence,
        confidence_reason=reporting.confidence_reason, summary=reporting.summary,
        affected_entities=correlation.affected_entities, timeline=correlation.timeline,
        claims=[*kept, *reporting.recommendations] or claims,  # never an empty report: keep all if all were dropped
        unknowns=list(dict.fromkeys([*investigation.unknowns, *reporting.extra_unknowns])),
        proposed_action=reporting.proposed_action)
    trace = MultiAgentTrace(triage=triage, investigation=investigation, correlation=correlation, verdicts=verdicts,
                            reporting=reporting, dropped_claim_ids=dropped, rounds=round_,
                            llm_calls=sum(s.attempts for s in stages), stages=stages)
    return MultiAgentRun(result=result, model=llm.model_name, attempts=attempts, trace=trace)
