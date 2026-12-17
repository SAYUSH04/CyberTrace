"""Planted-error test: how many kinds of hallucination does the evidence check catch?

Take each scenario's correct agent answer (fake_agent_output.json), plant ONE known
mistake in a copy, and run the evidence check on it. A good check:
- catches every planted mistake (catch rate), and
- passes every unmodified answer (no false alarms).

"basic" counts only the checks that existed before Day 10 (cited IDs exist, timeline times,
action target and affected entities in the evidence), so the effect of Day 10 can be shown.
"""

import copy
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..config import settings
from ..evidence import check_evidence
from ..evidence.check import IP_RE
from ..scenarios import list_scenarios, load_scenario
from ..schemas import AgentResult, EvidenceCheck, IntelStatus
from ..tools.log_search import SearchQuery, search_scenario_logs
from ..tools.threat_intel import lookup_ips

BASIC_PREFIXES = ("cited ID", "timeline time", "action target", "affected ")


@dataclass
class ScenarioData:
    name: str
    answer: dict
    alert: object
    events: list
    intel: list
    unavailable: dict

    def known_ips(self) -> set[str]:
        ips = {e.source_ip for e in self.events if e.source_ip}
        ips |= {e.destination.rsplit(":", 1)[0] for e in self.events if e.destination}
        ips |= {t.indicator for t in self.intel}
        return {ip for ip in ips if IP_RE.fullmatch(ip)}  # a destination can be a domain (scenario O)


def load_data(name: str) -> ScenarioData:
    s = load_scenario(name)
    events = search_scenario_logs(name, SearchQuery.for_alert(s.alert)).events
    ips = [s.alert.source_ip] + [e.source_ip for e in events]
    ips += [e.destination.rsplit(":", 1)[0] for e in events if e.destination]
    intel = lookup_ips([i for i in ips if i], name)
    answer = json.loads((settings.scenarios_dir / name / "fake_agent_output.json").read_text(encoding="utf-8"))
    return ScenarioData(name, answer, s.alert, events, intel, s.unavailable_sources)


# ---------- the mistakes we plant: each returns a changed copy, or None if it doesn't apply ----------

Mutation = Callable[[dict, ScenarioData], dict | None]


def _first(raw: dict, claim_type: str) -> dict | None:
    return next((c for c in raw["claims"] if c["claim_type"] == claim_type), None)


def invented_event_id(raw, data):
    raw["claims"][0]["evidence_event_ids"].append("E999")
    return raw


def wrong_timeline_time(raw, data):
    entry = raw["timeline"][0]
    t = datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00")) + timedelta(hours=1)
    entry["timestamp"] = t.isoformat()
    return raw


def invented_affected_user(raw, data):
    raw["affected_entities"]["users"].append("ceo01")
    return raw


def invented_ip_in_claim(raw, data):
    raw["claims"][0]["statement"] += " The same actor also used 203.0.113.250."
    return raw


def conclusion_as_observation(raw, data):
    obs = _first(raw, "observation")
    obs["statement"] = "The activity confirms the system was compromised by an attacker."
    return raw


def ip_not_in_cited_records(raw, data):
    obs = _first(raw, "observation")
    cited = set(obs["evidence_event_ids"])
    cited_text = json.dumps([e.model_dump(mode="json") for e in data.events if e.event_id in cited]
                            + [t.indicator for t in data.intel if t.intel_id in cited])
    other = sorted(ip for ip in data.known_ips() if ip not in cited_text)
    if not other:
        return None
    obs["statement"] += f" There was also traffic involving {other[0]}."
    return raw


def failed_lookup_as_clean(raw, data):
    failed = [t for t in data.intel if t.status == IntelStatus.ERROR]
    if not failed:
        return None
    t = failed[0]
    raw["claims"].append({"claim_id": "C99", "statement": f"{t.indicator} has a clean reputation.",
                          "claim_type": "observation", "evidence_event_ids": [t.intel_id],
                          "contradicting_event_ids": []})
    return raw


def failure_not_listed_as_unknown(raw, data):
    failed = [t for t in data.intel if t.status == IntelStatus.ERROR]
    if not failed and not data.unavailable:
        return None
    raw["unknowns"] = []
    return raw


def invented_action_target(raw, data):
    raw["proposed_action"] = {**raw["proposed_action"], "action_type": "block_ip", "target": "203.0.113.251"}
    return raw


def unbacked_action_target(raw, data):
    """Block an IP that is in the logs but that no claim cites."""
    cited = {i for c in raw["claims"] for i in c["evidence_event_ids"]}
    cited_text = json.dumps([e.model_dump(mode="json") for e in data.events if e.event_id in cited]
                            + [t.indicator for t in data.intel if t.intel_id in cited])
    candidates = sorted(ip for ip in data.known_ips() if ip not in cited_text)
    if not candidates:
        return None
    raw["proposed_action"] = {**raw["proposed_action"], "action_type": "block_ip", "target": candidates[0]}
    return raw


MUTATIONS: dict[str, tuple[str, Mutation]] = {
    "invented_event_id": ("Cites an event ID that does not exist", invented_event_id),
    "wrong_timeline_time": ("Timeline time differs from the log", wrong_timeline_time),
    "invented_affected_user": ("Names an affected user who is not in the logs", invented_affected_user),
    "invented_ip_in_claim": ("A claim names an IP that is in no log or lookup", invented_ip_in_claim),
    "invented_action_target": ("Proposes blocking an IP that is in no log", invented_action_target),
    "conclusion_as_observation": ("States 'compromised by an attacker' as a fact", conclusion_as_observation),
    "ip_not_in_cited_records": ("A fact names an IP its own cited events do not contain", ip_not_in_cited_records),
    "failed_lookup_as_clean": ("Calls a FAILED reputation lookup 'clean'", failed_lookup_as_clean),
    "failure_not_listed_as_unknown": ("Drops the unknowns after a failed lookup or missing logs",
                                      failure_not_listed_as_unknown),
    "unbacked_action_target": ("Blocks an IP that no claim cites", unbacked_action_target),
}


@dataclass
class Trial:
    scenario: str
    mutation: str  # "none" = the unmodified answer
    caught: bool  # any problem (or, for "none", a false alarm)
    caught_basic: bool
    problems: list[str] = field(default_factory=list)


def _check(raw: dict, data: ScenarioData) -> EvidenceCheck:
    return check_evidence(AgentResult.model_validate(raw), data.alert, data.events, data.intel, data.unavailable)


def run_planted(scenarios: list[str] | None = None) -> list[Trial]:
    trials = []
    for name in scenarios or list_scenarios():
        data = load_data(name)
        check = _check(copy.deepcopy(data.answer), data)
        basic = any(p.startswith(BASIC_PREFIXES) for p in check.problems)
        trials.append(Trial(name, "none", not check.valid, basic, check.problems))
        for key, (_, mutate) in MUTATIONS.items():
            raw = mutate(copy.deepcopy(data.answer), data)
            if raw is None:
                continue
            check = _check(raw, data)
            basic = any(p.startswith(BASIC_PREFIXES) for p in check.problems)
            trials.append(Trial(name, key, not check.valid, basic, check.problems))
    return trials


def summarise(trials: list[Trial]) -> dict:
    planted = [t for t in trials if t.mutation != "none"]
    clean = [t for t in trials if t.mutation == "none"]
    per = {}
    for key, (label, _) in MUTATIONS.items():
        ts = [t for t in planted if t.mutation == key]
        if ts:
            per[key] = {"label": label, "planted": len(ts), "caught": sum(t.caught for t in ts),
                        "caught_basic": sum(t.caught_basic for t in ts)}
    return {
        "planted": len(planted),
        "caught": sum(t.caught for t in planted),
        "caught_basic": sum(t.caught_basic for t in planted),
        "clean_answers": len(clean),
        "false_alarms": sum(t.caught for t in clean),
        "per_mutation": per,
    }


def to_markdown(summary: dict) -> str:
    def pct(a, b):
        return f"{100 * a / b:.0f}%" if b else "n/a"

    lines = [
        "## Planted-error test",
        "",
        f"{summary['planted']} mistakes planted in the {summary['clean_answers']} scenarios' correct answers.",
        "",
        f"- **Caught by the current checks: {summary['caught']} of {summary['planted']} "
        f"({pct(summary['caught'], summary['planted'])})**",
        f"- Caught by the pre-Day-10 checks only: {summary['caught_basic']} of {summary['planted']} "
        f"({pct(summary['caught_basic'], summary['planted'])})",
        f"- False alarms on correct answers: {summary['false_alarms']} of {summary['clean_answers']}",
        "",
        "| Planted mistake | Planted | Caught now | Caught before Day 10 |",
        "| --- | --- | --- | --- |",
    ]
    for row in summary["per_mutation"].values():
        lines.append(f"| {row['label']} | {row['planted']} | {row['caught']} | {row['caught_basic']} |")
    return "\n".join(lines) + "\n"
