"""Day 28: choose which events the agent reads.

A scenario has a dozen events. A real laptop can match thousands (one password-guessing run is one event per
try), which would overflow the prompt and bury the important ones. Code picks the most relevant, and counts the
rest exactly, so the agent knows it sees a part and never has to guess a total.
"""

from collections import Counter

from ..schemas import AlertIn, NormalisedEvent

# Rare events that change the story whenever they appear.
NOTABLE = {"successful_login", "user_created", "user_deleted", "admin_group_member_added", "group_member_added",
           "malware_detected", "malware_action_taken", "account_locked_out", "log_cleared", "service_installed",
           "sudo_denied", "cybertrace_action_report"}


def _spread(events: list, n: int) -> list:
    """n events spread evenly over the list, always with the first and the last."""
    if len(events) <= n:
        return events
    if n < 2:
        return events[:n]
    return [events[round(i * (len(events) - 1) / (n - 1))] for i in range(n)]


def select_events(alert: AlertIn, events: list[NormalisedEvent], limit: int) -> tuple[list[NormalisedEvent], dict | None]:
    """(events for the agent in time order, scope). scope is None when every event fits."""
    if len(events) <= limit:
        return events, None
    ids = set(alert.raw.get("matched_events", [])) if isinstance(alert.raw, dict) else set()
    matched = [e for e in events if e.event_id in ids]
    kept: dict[str, NormalisedEvent] = {}

    def take(candidates, room: int) -> None:
        for e in candidates:
            if room <= 0 or len(kept) >= limit:
                return
            if e.event_id not in kept:
                kept[e.event_id] = e
                room -= 1

    # 1. what the alert is about: the rare events in it first, then repeated ones spread over the attack
    take([e for e in reversed(matched) if e.event_type in NOTABLE], limit // 4)
    take(_spread(matched, limit // 3), limit // 3)
    # 2. one of each kind of event (type, user, IP), nearest to the alert first
    near = sorted(events, key=lambda e: abs((e.timestamp - alert.timestamp).total_seconds()))
    kinds: dict[tuple, NormalisedEvent] = {}
    for e in near:
        kinds.setdefault((e.event_type, e.outcome, e.principal, e.source_ip), e)
    take(sorted(kinds.values(), key=lambda e: e.event_type not in NOTABLE), limit)
    # 3. whatever is closest in time
    take(near, limit)

    scope = {
        "matching_events": len(events), "given_to_agent": len(kept),
        "alert_events": len(matched),
        "counts_by_type": dict(Counter(f"{e.event_type} ({e.outcome.value})" for e in events).most_common(12)),
        "first_event_at": events[0].timestamp.isoformat(), "last_event_at": events[-1].timestamp.isoformat(),
    }
    return sorted(kept.values(), key=lambda e: e.timestamp), scope
