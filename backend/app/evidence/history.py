"""Day 28: what CyberTrace already knows about a real case's user, host and IP.

Facts counted by code from the event store and from earlier decided cases. They tell the agent what is normal
here ("alice has logged in from this address 40 times") and what the reviewers decided before. They are
background, not evidence: they have no event ID, so a claim cannot cite them.
"""

from sqlalchemy.orm import Session

from ..db import live_events
from ..db import repository as repo
from ..origin import REAL, origin_of
from ..schemas import Case

MAX_CASES = 3


def _related(a: Case, b: Case) -> list[str]:
    x, y = a.alert, b.alert
    return [k for k, same in (("same IP", x.source_ip and x.source_ip == y.source_ip),
                              ("same rule and host", x.rule_name == y.rule_name and x.host and x.host == y.host),
                              ("same user and host", x.user and (x.user, x.host) == (y.user, y.host))) if same]


def build_history(session: Session, case: Case) -> dict | None:
    if origin_of(case) != REAL:
        return None
    history = live_events.login_history(session, case.alert.user, case.alert.source_ip, _start(session, case))
    earlier = []
    for other in repo.list_cases(session):  # newest first
        if other.case_id == case.case_id or other.decision is None or origin_of(other) != REAL:
            continue
        shared = _related(case, other)
        if shared:
            action = other.agent_result.proposed_action if other.agent_result else None
            earlier.append({"case_id": other.case_id, "date": other.created_at.date().isoformat(),
                            "rule": other.alert.rule_name, "in_common": shared,
                            "proposed_action": action.action_type.value if action else None,
                            "human_decision": other.decision.decision.value,
                            "human_reason": other.decision.reason[:200]})
        if len(earlier) == MAX_CASES:
            break
    if earlier:
        history["earlier_cases"] = earlier
    return history or None


def _start(session: Session, case: Case):
    """The time of the first event of this alert: history is what was known before it."""
    ids = set(case.alert.raw.get("matched_events", []))
    times = [e.timestamp for e in repo.get_case_events(session, case.case_id) if e.event_id in ids]
    return min(times, default=case.alert.timestamp)
