"""Every scenario in data/scenarios must pass end to end with its canned agent answer."""

import pytest

from app.scenario_runner import run_scenario
from app.scenarios import list_scenarios


@pytest.mark.parametrize("name", list_scenarios())
def test_scenario_end_to_end(client, name):
    report = run_scenario(client, name)
    failed = [f"{c.name}: {c.detail}" for c in report.checks if not c.passed]
    assert not failed, f"{name}: {failed}"


def test_scenarios_cover_the_main_outcomes():
    names = list_scenarios()
    assert {"a_suspicious_login", "c_incomplete_evidence", "d_contradictory_evidence", "e_intel_lookup_fails",
            "f_reviewer_rejects", "g_action_fails", "h_prompt_injection"} <= set(names)
