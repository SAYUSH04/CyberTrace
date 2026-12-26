"""Day 28: correct in code what code knows for certain, instead of paying for another AI answer.

Only four kinds of mistake are corrected, and none of them adds a fact:
- a timeline entry gets the time of the event it names; an entry for an event that does not exist is removed
- a user, host or IP that is not in the evidence is removed from "affected"
- an observation that states a conclusion ("compromised") is relabelled an inference
- a failed lookup or unavailable log source that the report forgot is added to the unknowns

A claim that cites a missing record, names something its records do not contain, or proposes an unsupported
action is NOT corrected here: the agent must answer again. The first answer still counts as failed in the
evaluation, so this never makes the hallucination numbers look better.
"""

import re
from datetime import UTC

from ..schemas import AgentResult, AlertIn, ClaimType, Entities, NormalisedEvent
from ..tools.threat_intel import IntelResult
from .check import CONCLUSION_RE, UNRELATED_RE, known_values, missing_unknowns


def repair_report(result: AgentResult, alert: AlertIn, events: list[NormalisedEvent], intel: list[IntelResult],
                  unavailable_sources: dict[str, str] | None = None) -> tuple[AgentResult, list[str]]:
    fixes: list[str] = []
    by_id = {e.event_id: e for e in events}

    timeline = []
    for entry in result.timeline:
        event = by_id.get(entry.event_id)
        if event is None:
            fixes.append(f"removed {entry.event_id} from the timeline: no such log event")
            continue
        if event.timestamp != entry.timestamp:
            fixes.append(f"corrected the time of {entry.event_id} in the timeline")
            entry = entry.model_copy(update={"timestamp": event.timestamp})
        timeline.append(entry)

    known = known_values(alert, events, intel)
    entities = result.affected_entities.model_dump()
    for kind in ("users", "hosts", "ips"):
        for value in [v for v in entities[kind] if v not in known]:
            entities[kind].remove(value)
            fixes.append(f"removed {value!r} from the affected {kind}: it is not in the evidence")

    claims = []
    for c in result.claims:
        if c.claim_type == ClaimType.OBSERVATION and CONCLUSION_RE.search(c.statement):
            fixes.append(f"claim {c.claim_id} states a conclusion, so it is now an inference")
            c = c.model_copy(update={"claim_type": ClaimType.INFERENCE})
        claims.append(c)

    added = missing_unknowns(result.unknowns, intel, unavailable_sources)
    fixes += [f"added to unknowns: {line}" for line in added]
    return result.model_copy(update={
        "timeline": sorted(timeline, key=lambda t: t.timestamp), "affected_entities": Entities(**entities),
        "claims": claims, "unknowns": [*result.unknowns, *added]}), fixes


GLUED_TIME_RE = re.compile(r"(?<![\d:.])(\d{2})(\d{2}):(\d{2})(?![\d:])")  # "2011:35", meant as 20:11:35


def tidy_report(result: AgentResult, events: list[NormalisedEvent]) -> tuple[AgentResult, list[str]]:
    """Two wording mistakes that do not fail the evidence check, corrected on every final answer:
    - an observation that calls activity "unrelated" is relabelled an inference: no log can show that
    - a time with a missing colon ("2011:35") is written 20:11:35, only if an event happened at exactly that time
    """
    fixes: list[str] = []
    times = {e.timestamp.astimezone(UTC).strftime("%H:%M:%S") for e in events}

    def fix_time(match: re.Match) -> str:
        time = ":".join(match.groups())
        if time not in times:
            return match.group(0)
        note = f"wrote the time {match.group(0)} as {time}"
        if note not in fixes:
            fixes.append(note)
        return time

    def text(value: str) -> str:
        return GLUED_TIME_RE.sub(fix_time, value)

    claims = []
    for c in result.claims:
        kind = c.claim_type
        if kind == ClaimType.OBSERVATION and UNRELATED_RE.search(c.statement):
            fixes.append(f"claim {c.claim_id} says activity is unrelated, which no log can show, so it is now an inference")
            kind = ClaimType.INFERENCE
        claims.append(c.model_copy(update={"claim_type": kind, "statement": text(c.statement)}))
    action = result.proposed_action
    return result.model_copy(update={
        "summary": text(result.summary), "confidence_reason": text(result.confidence_reason), "claims": claims,
        "timeline": [t.model_copy(update={"description": text(t.description)}) for t in result.timeline],
        "unknowns": [text(u) for u in result.unknowns],
        "proposed_action": action.model_copy(update={"reason": text(action.reason)})}), fixes
