from datetime import UTC, datetime

import pytest

from app.response.policy import check_policy
from app.response.verify import verify_action
from app.scenarios import load_scenario
from app.schemas import CheckOutcome, NormalisedEvent, ProposedAction


def action(kind: str, target: str | None) -> ProposedAction:
    return ProposedAction(action_type=kind, target=target, reason="r", expected_benefit="b",
                          possible_impact="i", reversible=True)


@pytest.mark.parametrize(("kind", "target", "allowed"), [
    ("block_ip", "203.0.113.10", True),
    ("block_ip", "10.0.0.12", False),  # internal
    ("block_ip", "127.0.0.1", False),
    ("block_ip", "not-an-ip", False),
    ("disable_account", "user01", True),
    ("disable_account", "Administrator", False),  # protected
    ("isolate_host", "workstation-01", True),
    ("isolate_host", "dc-01", False),
    ("escalate_to_analyst", None, True),
])
def test_policy(kind, target, allowed):
    assert check_policy(action(kind, target)).allowed is allowed


def event(eid, etype, outcome, **kw) -> NormalisedEvent:
    return NormalisedEvent(event_id=eid, timestamp=datetime(2026, 12, 1, 3, tzinfo=UTC),
                           source="test", event_type=etype, outcome=outcome, **kw)


def test_block_effective_on_scenario_a():
    later = load_scenario("a_suspicious_login").post_action_logs
    assert verify_action(action("block_ip", "203.0.113.10"), later).outcome == CheckOutcome.EFFECTIVE


def test_block_not_effective_when_traffic_continues():
    later = [event("E1", "inbound_connection", "success", source_ip="203.0.113.10")]
    check = verify_action(action("block_ip", "203.0.113.10"), later)
    assert check.outcome == CheckOutcome.NOT_EFFECTIVE and check.evidence_event_ids == ["E1"]


def test_block_inconclusive_without_later_activity():
    assert verify_action(action("block_ip", "203.0.113.10"), []).outcome == CheckOutcome.INCONCLUSIVE


def test_disable_account_not_effective_if_user_logs_in():
    later = [event("E2", "successful_login", "success", principal="user01")]
    assert verify_action(action("disable_account", "user01"), later).outcome == CheckOutcome.NOT_EFFECTIVE


def test_escalation_has_nothing_to_verify():
    assert verify_action(action("escalate_to_analyst", None), []).outcome == CheckOutcome.NOT_APPLICABLE
