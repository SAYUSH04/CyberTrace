"""Deterministic checks on the agent's answer. No AI here: plain code that
catches invented evidence (design principle 3: an LLM explanation is not evidence).

Checks:
1. every cited ID is a real event or threat-intel result given to the agent
2. every timeline entry has the same timestamp as the event it names
3. the proposed action's target appears in the evidence
"""

from ..schemas import ActionType, AgentResult, AlertIn, EvidenceCheck, NormalisedEvent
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
    if action.action_type not in NO_TARGET_ACTIONS and action.target not in _known_values(alert, events, intel):
        problems.append(f"action target {action.target!r} does not appear in the evidence")

    return EvidenceCheck(valid=not problems, cited_event_ids=sorted(cited), missing_event_ids=missing,
                         problems=problems)
