"""Post-action check: did the action actually work? (design principle 19)

Reads the events that appeared after the action (the scenario's
post_action_logs.json in the MVP) and looks for activity the action
should have stopped.
"""

from datetime import UTC, datetime

from ..schemas import ActionType, CheckOutcome, NormalisedEvent, Outcome, PostActionCheck, ProposedAction


def _result(outcome: CheckOutcome, explanation: str, events: list[NormalisedEvent] = ()) -> PostActionCheck:
    return PostActionCheck(outcome=outcome, explanation=explanation, evidence_event_ids=[e.event_id for e in events],
                           evidence_events=list(events), checked_at=datetime.now(UTC))


def verify_action(action: ProposedAction, later_events: list[NormalisedEvent]) -> PostActionCheck:
    t = action.target
    if action.action_type == ActionType.BLOCK_IP:
        related = [e for e in later_events if e.source_ip == t]
        new_logins = [e for e in related if e.event_type.endswith("login") and e.outcome == Outcome.SUCCESS]
        allowed = [e for e in related if e.event_type.endswith("connection") and e.outcome == Outcome.SUCCESS]
        denied = [e for e in related if e.event_type.endswith("connection") and e.outcome == Outcome.FAILURE]
        if new_logins or allowed:
            return _result(CheckOutcome.NOT_EFFECTIVE, f"Traffic from {t} is still getting through after the block",
                           new_logins + allowed)
        if denied:
            return _result(CheckOutcome.EFFECTIVE, f"{len(denied)} later connection attempts from {t} were denied",
                           denied)
        return _result(CheckOutcome.INCONCLUSIVE, f"No later activity from {t}, so the block is untested")
    if action.action_type == ActionType.DISABLE_ACCOUNT:
        logins = [e for e in later_events if e.principal == t and e.event_type.endswith("login")
                  and e.outcome == Outcome.SUCCESS]
        if logins:
            return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} still logged in after being disabled", logins)
        return _result(CheckOutcome.INCONCLUSIVE, f"No successful logins for {t} after the action")
    if action.action_type == ActionType.ISOLATE_HOST:
        traffic = [e for e in later_events if e.asset_id == t and e.event_type.endswith("connection")
                   and e.outcome == Outcome.SUCCESS]
        if traffic:
            return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} still had network traffic after isolation", traffic)
        return _result(CheckOutcome.INCONCLUSIVE, f"No network traffic from {t} after the action")
    # Day 15
    if action.action_type == ActionType.KILL_PROCESS:
        running = [e for e in later_events if e.process == t and e.event_type in ("process_start", "process_running")]
        stopped = [e for e in later_events if e.process == t and e.event_type == "process_terminated"]
        if running:
            return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} was running again after it was killed", running)
        if stopped:
            return _result(CheckOutcome.EFFECTIVE, f"{t} was terminated and did not start again", stopped)
        return _result(CheckOutcome.INCONCLUSIVE, f"No later process events for {t}")
    if action.action_type == ActionType.QUARANTINE_FILE:
        used = [e for e in later_events if e.file_path == t and e.event_type in ("file_executed", "file_accessed", "process_start")]
        moved = [e for e in later_events if e.file_path == t and e.event_type == "file_quarantined"]
        if used:
            return _result(CheckOutcome.NOT_EFFECTIVE, f"{t} was still used after quarantine", used)
        if moved:
            return _result(CheckOutcome.EFFECTIVE, f"{t} is in quarantine and was not used again", moved)
        return _result(CheckOutcome.INCONCLUSIVE, f"No later events for {t}")
    if action.action_type == ActionType.RESET_PASSWORD:
        logins = [e for e in later_events if e.principal == t and e.event_type.endswith("login")
                  and e.outcome == Outcome.SUCCESS and e.raw.get("old_password")]
        refused = [e for e in later_events if e.principal == t and e.event_type.endswith("login")
                   and e.outcome == Outcome.FAILURE]
        if logins:
            return _result(CheckOutcome.NOT_EFFECTIVE, f"The old password for {t} still worked after the reset", logins)
        if refused:
            return _result(CheckOutcome.EFFECTIVE, f"{len(refused)} later login attempt(s) for {t} with the old password "
                           "were refused", refused)
        return _result(CheckOutcome.INCONCLUSIVE, f"Nobody tried the old password for {t} after the reset")
    return _result(CheckOutcome.NOT_APPLICABLE, "This action changes no system, so there is nothing to verify")
