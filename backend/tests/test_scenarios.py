"""Every scenario folder must load cleanly and be internally consistent."""

import pytest

from app.scenarios import list_scenarios, load_scenario
from app.schemas import ActionType

SCENARIOS = list_scenarios()


def test_at_least_one_scenario_exists():
    assert "a_suspicious_login" in SCENARIOS


@pytest.mark.parametrize("name", SCENARIOS)
def test_scenario_loads_and_ids_are_unique(name):
    s = load_scenario(name)
    ids = [e.event_id for e in s.logs + s.post_action_logs]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("name", SCENARIOS)
def test_expected_ids_exist_in_logs(name):
    s = load_scenario(name)
    known = {e.event_id for e in s.logs}
    for key in ("must_cite_event_ids", "should_mention_event_ids", "must_not_cite_as_evidence"):
        missing = set(s.expected.get(key, [])) - known
        assert not missing, f"{key} refers to unknown events {missing}"


@pytest.mark.parametrize("name", SCENARIOS)
def test_expected_actions_are_valid(name):
    for action in load_scenario(name).expected.get("acceptable_actions", []):
        ActionType(action["action_type"])


def test_scenario_a_alert_matches_its_events():
    s = load_scenario("a_suspicious_login")
    matched = set(s.alert.raw["matched_events"])
    by_id = {e.event_id: e for e in s.logs}
    assert matched <= by_id.keys()
    assert all(by_id[i].source_ip == s.alert.source_ip for i in matched)
