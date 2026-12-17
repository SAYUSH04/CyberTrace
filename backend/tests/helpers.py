"""Shared helpers for agent tests."""

import json

from app.agents.single import AgentInput
from app.config import settings
from app.scenarios import load_scenario
from app.tools.log_search import SearchQuery, search_scenario_logs
from app.tools.threat_intel import lookup_ips

SCENARIO = "a_suspicious_login"


def scenario_input(name: str = SCENARIO) -> AgentInput:
    alert = load_scenario(name).alert
    events = search_scenario_logs(name, SearchQuery.for_alert(alert)).events
    # same order as the pipeline's _external_ips, so T1, T2... match a real run
    ips = [alert.source_ip] + [e.source_ip for e in events]
    ips += [e.destination.rsplit(":", 1)[0] for e in events if e.destination]
    ips = [ip for ip in ips if ip]
    return AgentInput(alert=alert, events=events, threat_intel=lookup_ips(ips, name))


def canned_output(name: str = SCENARIO) -> dict:
    return json.loads((settings.scenarios_dir / name / "fake_agent_output.json").read_text(encoding="utf-8"))
