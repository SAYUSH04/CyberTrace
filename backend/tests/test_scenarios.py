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
        missing = {i for i in s.expected.get(key, []) if not i.startswith("T")} - known  # T1... = intel IDs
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


@pytest.mark.parametrize("name", SCENARIOS)
def test_fake_agent_output_is_valid_and_grounded(name):
    from app.config import settings
    from app.evidence import check_evidence
    from app.schemas import AgentResult

    from .helpers import scenario_input

    path = settings.scenarios_dir / name / "fake_agent_output.json"
    if not path.exists():
        pytest.skip("no canned answer for this scenario")
    data = scenario_input(name)
    result = AgentResult.model_validate_json(path.read_text(encoding="utf-8"))
    assert check_evidence(result, data.alert, data.events, data.threat_intel).valid
