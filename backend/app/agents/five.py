"""Phase 3: the five-agent workflow (AGENT_MODE=five).

    Triage -> Investigation -> Correlation -> Verifier -> Reporting -> AgentResult
                    ^               ^            |
                    +---------------+--(once)----+   rejected claims go back to the agent that wrote them

It returns the same AgentRun as the single agent, plus a trace, so everything after it (evidence
check, policy pre-check, approval, response) is unchanged.

How this fights hallucination:
- code checks every claim before any AI judges it, and a failed code check cannot be overruled
- a separate Verifier agent, which did not write the claims, compares them with the records
- a claim still rejected after one correction is removed; Reporting never sees it, nor records only it cited
- what code knows for certain (times, failed lookups, missing logs) is filled in by code

LLM calls per case: 5 when nothing is rejected, at most 8 with the correction round. Invalid JSON and
the pipeline's one retry (which repeats only Reporting) can add a few more.
"""

from dataclasses import dataclass

from ..evidence.check import check_claims, known_values, missing_unknowns
from ..llm import LLMClient
from ..schemas import AgentResult, Claim, ClaimType, Entities, TimelineEntry
from ..schemas.five_agents import (
    REJECTED,
    ClaimStatus,
    ClaimVerdict,
    CorrelationResult,
    Finding,
    FiveAgentTrace,
    StageRecord,
)
from . import correlation, investigation, reporting, triage, verifier
from .base import StageRun
from .single.agent import AgentError, AgentInput, AgentRun

MAX_ROUNDS = 2


@dataclass
class FiveAgentRun(AgentRun):
    trace: FiveAgentTrace | None = None


def to_claims(findings: list[Finding], prefix: str, kind: ClaimType) -> list[Claim]:
    """Code gives each finding its ID and type. model_construct: an uncited observation must reach the
    checks below (which reject it) instead of failing the whole answer."""
    return [Claim.model_construct(claim_id=f"{prefix}{n}", statement=f.statement, claim_type=kind,
                                  evidence_event_ids=f.evidence_event_ids,
                                  contradicting_event_ids=f.contradicting_event_ids)
            for n, f in enumerate(findings, 1)]


def _code_verdicts(claims: list[Claim], data: AgentInput, round_: int) -> list[ClaimVerdict]:
    """The claims that fail a code check."""
    problems = check_claims(claims, data.alert, data.events, data.threat_intel)
    return [_verdict(c, ClaimStatus.UNSUPPORTED, "code", "; ".join(problems[c.claim_id]), round_)
            for c in claims if problems[c.claim_id]]


def _verdict(claim: Claim, status: ClaimStatus, by: str, reason: str, round_: int) -> ClaimVerdict:
    return ClaimVerdict(claim_id=claim.claim_id, claim_type=claim.claim_type, statement=claim.statement,
                        evidence_event_ids=claim.evidence_event_ids, status=status, decided_by=by, reason=reason,
                        round=round_)


def _feedback(rejected: list[ClaimVerdict], kind: ClaimType) -> list[str]:
    return [f"{v.statement} -> {v.status.value}: {v.reason}" for v in rejected if v.claim_type == kind]


class _Run:
    """One investigation: counts calls and keeps the trace while the agents work."""

    def __init__(self, llm: LLMClient, data: AgentInput):
        self.llm, self.data = llm, data
        self.stages: list[StageRecord] = []
        self.attempts = []

    def record(self, run: StageRun, round_: int = 1):
        self.stages.append(StageRecord(agent=run.agent, round=round_, llm_calls=len(run.attempts), seconds=run.seconds,
                                       errors=[a.error for a in run.attempts if a.error]))
        self.attempts += run.attempts
        return run.result

    def verify(self, claims: list[Claim], round_: int) -> list[ClaimVerdict]:
        failed = {v.claim_id: v for v in _code_verdicts(claims, self.data, round_)}
        if failed and round_ < MAX_ROUNDS:
            # These must be corrected anyway: save the Verifier's call for the corrected claims.
            return list(failed.values())
        to_review = [c for c in claims if c.claim_id not in failed]
        reviews = {}
        if to_review:
            reviews = {r.claim_id: r for r in self.record(verifier.run(self.llm, self.data, to_review), round_).reviews}
        out = []
        for c in claims:
            if c.claim_id in failed:
                out.append(failed[c.claim_id])
            elif c.claim_id in reviews:
                r = reviews[c.claim_id]
                out.append(_verdict(c, r.status, "verifier", r.reason, round_))
            else:  # silence is not support
                out.append(_verdict(c, ClaimStatus.INSUFFICIENT, "verifier", "the Verifier did not review this claim",
                                    round_))
        return out


def _clean_entities(found: Entities, data: AgentInput, fixes: list[str]) -> Entities:
    known = known_values(data.alert, data.events, data.threat_intel)
    kept = found.model_dump()
    for kind in ("users", "hosts", "ips"):
        for value in [v for v in kept[kind] if v not in known]:
            kept[kind].remove(value)
            fixes.append(f"removed {value!r} from the affected {kind}: it is not in the evidence")
    return Entities(**kept)


def _clean_timeline(found: CorrelationResult, data: AgentInput, fixes: list[str]) -> list[TimelineEntry]:
    by_id = {e.event_id: e for e in data.events}
    entries = []
    for item in found.timeline:
        if item.event_id in by_id:
            entries.append(TimelineEntry(timestamp=by_id[item.event_id].timestamp, event_id=item.event_id,
                                         description=item.description))
        else:
            fixes.append(f"removed {item.event_id!r} from the timeline: no such log event")
    return sorted(entries, key=lambda e: e.timestamp)


def run_five(llm: LLMClient, data: AgentInput, reviewer_request: str | None = None) -> FiveAgentRun:
    run = _Run(llm, data)
    fixes: list[str] = []
    rejected_ever: list[ClaimVerdict] = []
    triaged = run.record(triage.run(llm, data.alert))

    found = linked = None
    feedback: dict[ClaimType, list[str]] = {}
    for round_ in range(1, MAX_ROUNDS + 1):
        # In round 2 only the agent whose claims were rejected works again (Correlation always
        # follows a changed Investigation, because it builds on it).
        redo_facts = found is None or feedback.get(ClaimType.OBSERVATION)
        if redo_facts:
            found = run.record(investigation.run(llm, data, triaged, found, feedback.get(ClaimType.OBSERVATION),
                                                 reviewer_request), round_)
        observations = to_claims(found.observations, "O", ClaimType.OBSERVATION)
        linked = run.record(correlation.run(llm, data, observations, found.unknowns, linked,
                                            feedback.get(ClaimType.INFERENCE)), round_)
        claims = observations + to_claims(linked.inferences, "I", ClaimType.INFERENCE)
        verdicts = run.verify(claims, round_)
        rejected = [v for v in verdicts if v.status in REJECTED]
        rejected_ever += rejected
        if not rejected:
            break
        feedback = {k: _feedback(rejected, k) for k in (ClaimType.OBSERVATION, ClaimType.INFERENCE)}

    rejected_ids = {v.claim_id for v in rejected}
    kept = [c for c in claims if c.claim_id not in rejected_ids]
    if not kept:
        raise AgentError("the Verifier rejected every claim, so there is nothing reliable to report", run.attempts)
    timeline = _clean_timeline(linked, data, fixes)
    entities = _clean_entities(linked.affected_entities, data, fixes)
    unknowns = list(found.unknowns)
    for line in missing_unknowns(unknowns, data.threat_intel, data.unavailable_sources):
        unknowns.append(line)
        fixes.append(f"added to unknowns: {line}")

    base = AgentResult.model_construct(alert_category=triaged.alert_category, affected_entities=entities,
                                       timeline=timeline, claims=kept, unknowns=unknowns)
    trace = FiveAgentTrace(triage=triaged, stages=run.stages, verdicts=verdicts,
                           rejected=rejected_ever, code_fixes=fixes)
    return _report(run, base, trace, None, reviewer_request)


def retry_report(llm: LLMClient, data: AgentInput, previous: FiveAgentRun, problems: list[str],
                 reviewer_request: str | None = None) -> FiveAgentRun:
    """The pipeline's one retry. Claims, times and entities were already checked, so whatever the final
    evidence check still finds was written by Reporting: only that agent works again (1 call, not 5)."""
    run = _Run(llm, data)
    run.stages, run.attempts = list(previous.trace.stages), list(previous.attempts)
    base = previous.result.model_copy(
        update={"claims": [c for c in previous.result.claims if c.claim_type != ClaimType.RECOMMENDATION]})
    trace = previous.trace.model_copy(update={"stages": run.stages, "code_fixes": list(previous.trace.code_fixes)})
    return _report(run, base, trace, problems, reviewer_request)


def _report(run: _Run, base: AgentResult, trace: FiveAgentTrace, problems: list[str] | None,
            reviewer_request: str | None) -> FiveAgentRun:
    data, status = run.data, {v.claim_id: v.status.value for v in trace.verdicts}
    cited = base.cited_event_ids()
    # Only the records behind the surviving claims: less to read, less to misread.
    seen = data.model_copy(update={
        "events": [e for e in data.events if e.event_id in cited],
        "attack_techniques": [t for t in data.attack_techniques if cited & set(t.event_ids)]})
    earlier = {"alert_category": base.alert_category,
               "preliminary_severity": trace.triage.preliminary_severity.value,
               "verified_claims": [{**c.model_dump(mode="json"), "verdict": status[c.claim_id]} for c in base.claims],
               "affected_entities": base.affected_entities.model_dump(mode="json"),
               "unknowns": base.unknowns}
    round_ = 2 if problems else 1
    report = run.record(reporting.run(run.llm, seen, earlier, problems, reviewer_request), round_)

    advice = to_claims(report.recommendations, "R", ClaimType.RECOMMENDATION)
    bad = _code_verdicts(advice, data, round_)
    bad_ids = {v.claim_id for v in bad}
    trace = trace.model_copy(update={"rejected": [*trace.rejected, *bad], "stages": run.stages})
    result = AgentResult(
        alert_category=base.alert_category, severity=report.severity, confidence=report.confidence,
        confidence_reason=report.confidence_reason, summary=report.summary,
        affected_entities=base.affected_entities, timeline=base.timeline,
        claims=[*base.claims, *(c for c in advice if c.claim_id not in bad_ids)],
        unknowns=list(dict.fromkeys([*base.unknowns, *report.extra_unknowns])),
        proposed_action=report.proposed_action)
    return FiveAgentRun(result=result, model=run.llm.model_name, attempts=run.attempts, trace=trace)
