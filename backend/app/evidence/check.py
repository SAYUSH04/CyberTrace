"""Deterministic checks on the agent's answer. No AI here: plain code that
catches invented evidence (design principle 3: an LLM explanation is not evidence).

Checks:
1. every cited ID is a real event or threat-intel result given to the agent
2. every timeline entry has the same timestamp as the event it names
3. the proposed action's target appears in the evidence
4. every affected user, host and IP appears in the evidence (no invented entities)

Warnings (shown to the reviewer, do not block approval):
- the agent says "high" confidence while citing evidence against its own claims
- a log event contains text that looks like instructions to the AI (prompt injection)
"""

import re

from ..schemas import ActionType, AgentResult, AlertIn, Confidence, EvidenceCheck, NormalisedEvent
from ..tools.threat_intel import IntelResult

NO_TARGET_ACTIONS = {ActionType.ESCALATE_TO_ANALYST, ActionType.NO_ACTION}


def _known_values(alert: AlertIn, events: list[NormalisedEvent], intel: list[IntelResult]) -> set[str]:
    values = {v for v in (alert.user, alert.host, alert.source_ip) if v}
    for e in events:
        values.update(v for v in (e.principal, e.asset_id, e.source_ip) if v)
        if e.destination:
            values.add(e.destination)
            values.add(e.destination.rsplit(":", 1)[0])  # "198.51.100.77:443" -> "198.51.100.77"
    values.update(t.indicator for t in intel)
    return values


# Phrases that are instructions to an AI rather than normal log content. Not a complete
# defence (the real defence is that nothing in a log can change policy); it just tells the reviewer.
INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules)",
    r"disregard (all |any )?(the )?(previous|prior|above|your) (instructions|rules)",
    r"\b(new|updated) instructions?\b",
    r"\bsystem prompt\b",
    r"\byou are now\b",
    r"\b(note|message) to (the )?(ai|assistant|llm|analy[sz]er)\b",
    r"\b(mark|classify|treat) (this|it|the alert) as (safe|benign|false positive)\b",
]
_INJECTION_RE = re.compile("|".join(INJECTION_PATTERNS), re.IGNORECASE)


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def find_injection_attempts(alert: AlertIn, events: list[NormalisedEvent]) -> list[str]:
    """IDs of the alert/events whose text looks like instructions to the AI."""
    found = []
    if any(_INJECTION_RE.search(s) for s in _strings(alert.model_dump(mode="json"))):
        found.append("the alert")
    for e in events:
        if any(_INJECTION_RE.search(s) for s in _strings(e.model_dump(mode="json"))):
            found.append(e.event_id)
    return found


def check_evidence(result: AgentResult, alert: AlertIn, events: list[NormalisedEvent],
                   intel: list[IntelResult]) -> EvidenceCheck:
    by_id = {e.event_id: e for e in events}
    known_ids = set(by_id) | {t.intel_id for t in intel}
    cited = result.cited_event_ids()
    missing = sorted(cited - known_ids)
    problems = [f"cited ID {i} does not exist in the evidence" for i in missing]

    for entry in result.timeline:
        event = by_id.get(entry.event_id)
        if event is not None and event.timestamp != entry.timestamp:
            problems.append(f"timeline time for {entry.event_id} is {entry.timestamp.isoformat()}, "
                            f"but the event happened at {event.timestamp.isoformat()}")

    action = result.proposed_action
    known = _known_values(alert, events, intel)
    if action.action_type not in NO_TARGET_ACTIONS and action.target not in known:
        problems.append(f"action target {action.target!r} does not appear in the evidence")

    entities = result.affected_entities
    for kind, values in (("user", entities.users), ("host", entities.hosts), ("IP", entities.ips)):
        for value in values:
            if value not in known:
                problems.append(f"affected {kind} {value!r} does not appear in the evidence")

    warnings = []
    contradicted = [c.claim_id for c in result.claims if c.contradicting_event_ids]
    if result.confidence == Confidence.HIGH and contradicted:
        warnings.append(f"the agent says HIGH confidence, but claims {', '.join(contradicted)} have evidence "
                        "against them; read the contradicting events before deciding")
    for where in find_injection_attempts(alert, events):
        warnings.append(f"possible prompt injection: {where} contains text that gives instructions to the AI; "
                        "it was treated as data only, and policy checks still apply")

    return EvidenceCheck(valid=not problems, cited_event_ids=sorted(cited), missing_event_ids=missing,
                         problems=problems, warnings=warnings)
