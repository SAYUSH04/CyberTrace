"""LLM_PROVIDER=fake with AGENT_MODE=five: splits one canned report into five agents' answers.

This only lets the team click through the five-agent flow and test it without a key. Its Verifier
approves everything, so it says NOTHING about how accurate the five agents are; only live runs do.
"""

import json
import re
from collections.abc import Callable

from pydantic import BaseModel

from ..schemas import AgentResult, Claim, ClaimType
from ..schemas.five_agents import (
    ClaimReview,
    ClaimStatus,
    CorrelationResult,
    Finding,
    InvestigationResult,
    ReportingResult,
    TimelineItem,
    TriageResult,
    VerifierResult,
)


def _block(prompt: str, tag: str) -> dict:
    return json.loads(re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", prompt, re.S).group(1))


def _finding(c: Claim) -> Finding:
    return Finding(statement=c.statement, evidence_event_ids=c.evidence_event_ids,
                   contradicting_event_ids=c.contradicting_event_ids)


class OfflineFiveAgents:
    model_name = "fake"

    def __init__(self, report: Callable[[str], str]):
        self._make_report = report
        self._report: AgentResult | None = None
        self.calls: list[dict] = []

    def generate_json(self, system: str, prompt: str, schema: type[BaseModel]) -> str:
        self.calls.append({"system": system, "prompt": prompt, "schema": schema.__name__})
        return self._answer(prompt, schema).model_dump_json()

    def _claims(self, kind: ClaimType) -> list[Finding]:
        return [_finding(c) for c in self._report.claims if c.claim_type == kind]

    def _answer(self, prompt: str, schema: type[BaseModel]) -> BaseModel:
        if schema is TriageResult:
            alert = _block(prompt, "alert")
            return TriageResult(
                alert_category=alert["rule_name"], preliminary_severity=alert["severity"],
                entities_of_interest={"users": [alert["user"]] if alert.get("user") else [],
                                      "hosts": [alert["host"]] if alert.get("host") else [],
                                      "ips": [alert["source_ip"]] if alert.get("source_ip") else []},
                questions=["Which related events do the logs show?", "Could the activity be approved or harmless?"])
        if schema is InvestigationResult:
            self._report = AgentResult.model_validate_json(self._make_report(prompt))
            return InvestigationResult(observations=self._claims(ClaimType.OBSERVATION), unknowns=self._report.unknowns)
        if schema is CorrelationResult:
            return CorrelationResult(
                timeline=[TimelineItem(event_id=t.event_id, description=t.description) for t in self._report.timeline],
                inferences=self._claims(ClaimType.INFERENCE), affected_entities=self._report.affected_entities)
        if schema is VerifierResult:
            return VerifierResult(reviews=[
                ClaimReview(claim_id=c["claim_id"], status=ClaimStatus.VERIFIED, reason="Offline answer, not a real review.")
                for c in _block(prompt, "earlier_agents")["claims_to_verify"]])
        if schema is ReportingResult:
            r = self._report
            return ReportingResult(summary=r.summary, severity=r.severity, confidence=r.confidence,
                                   confidence_reason=r.confidence_reason, proposed_action=r.proposed_action,
                                   recommendations=self._claims(ClaimType.RECOMMENDATION))
        raise ValueError(f"OfflineFiveAgents cannot answer {schema.__name__}")
