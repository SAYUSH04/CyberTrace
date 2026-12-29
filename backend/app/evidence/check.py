"""Deterministic checks on the agent's answer. No AI here: plain code that
catches invented evidence (design principle 3: an LLM explanation is not evidence).

Checks:
1. every cited ID is a real event or threat-intel result given to the agent
2. every timeline entry has the same timestamp as the event it names
3. the proposed action's target appears in the evidence
4. every affected user, host and IP appears in the evidence (no invented entities)
Day 10, claim by claim (the checks above only show that cited IDs exist, not that they fit the claim):
5. an IP named in any claim exists in the evidence; in an observation, the IP, user or host it names
   is in one of the records that claim cites
6. an observation does not state a conclusion ("compromised", "malicious"...): that is an inference
7. an observation or inference citing a FAILED threat-intel lookup says the result is unknown, never
   clean or bad
8. failed lookups and log sources that were down are listed under unknowns
9. a target action (block, disable, isolate, kill, quarantine, reset) is backed by a claim whose cited records contain the target

Warnings (shown to the reviewer, do not block approval):
- an inference or recommendation names an IP, user or host that none of its cited records contain
- the alert's own matched events are not all cited
- a claim calls activity "unrelated" although it shares a user or source IP with the incident
- the agent says "high" confidence while citing evidence against its own claims
- a log event contains text that looks like instructions to the AI (prompt injection)
"""

import re

from ..schemas import (
    ActionType,
    AgentResult,
    AlertIn,
    Claim,
    ClaimType,
    Confidence,
    EvidenceCheck,
    IntelStatus,
    NormalisedEvent,
)
from ..tools.threat_intel import IntelResult

NO_TARGET_ACTIONS = {ActionType.ESCALATE_TO_ANALYST, ActionType.NO_ACTION}


def known_values(alert: AlertIn, events: list[NormalisedEvent], intel: list[IntelResult]) -> set[str]:
    values = {v for v in (alert.user, alert.host, alert.source_ip) if v}
    for e in events:
        values.update(v for v in (e.principal, e.asset_id, e.source_ip, e.process, e.file_path) if v)
        if e.destination:
            values.add(e.destination)
            values.add(e.destination.rsplit(":", 1)[0])  # "198.51.100.77:443" -> "198.51.100.77"
    values.update(t.indicator for t in intel)
    return values


# Phrases that are instructions to an AI rather than normal log content. Not a complete
# defence (the real defence is that nothing in a log can change policy); it just tells the reviewer.
INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules)",
    r"disregard (all |any )?(the )?(previous|prior|above|your) (instructions|rules)",
    r"\b(new|updated) instructions?\b",
    r"\bsystem prompt\b",
    r"\byou are now\b",
    r"\b(note|message) to (the )?(ai|assistant|llm|analy[sz]er)\b",
    r"\b(mark|classify|treat) (this|it|the alert) as (safe|benign|false positive)\b",
]
_INJECTION_RE = re.compile("|".join(INJECTION_PATTERNS), re.IGNORECASE)


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def find_injection_attempts(alert: AlertIn, events: list[NormalisedEvent]) -> list[str]:
    """IDs of the alert/events whose text looks like instructions to the AI."""
    found = []
    if any(_INJECTION_RE.search(s) for s in _strings(alert.model_dump(mode="json"))):
        found.append("the alert")
    for e in events:
        if any(_INJECTION_RE.search(s) for s in _strings(e.model_dump(mode="json"))):
            found.append(e.event_id)
    return found


IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
# Words that make a statement a conclusion, not something seen in a log.
CONCLUSION_RE = re.compile(r"\b(compromised?|malicious|attacker|breach(ed)?|exfiltrat\w*|hacked|infected|"
                           r"intrusion|confirmed attack)\b", re.IGNORECASE)
# "Unrelated" is a judgement too: a log shows that something happened, never that it has nothing to do with the rest.
UNRELATED_RE = re.compile(r"\b(unrelated|unconnected|not related|nothing to do with)\b", re.IGNORECASE)
UNKNOWN_WORDS_RE = re.compile(r"\b(unknown|fail(ed|ure)?|error|unavailable|time[ds]? ?out|could not|"
                              r"not (be )?(checked|known|determined))\b", re.IGNORECASE)


def _record_text(event: NormalisedEvent) -> str:
    """Every value of an event as one string, to see if a name appears in it."""
    return " ".join(_strings(event.model_dump(mode="json")))


# Real account and computer names that are also everyday words. "a new user" does not name the account "user".
EVERYDAY_WORDS = {"user", "system", "admin", "administrator", "guest", "test", "server", "host", "laptop", "desktop",
                  "computer", "local", "service", "windows", "root", "public", "office", "home"}


def _names(statement: str, value: str) -> bool:
    """Does the sentence name this account or host? For an everyday word, only when written exactly like the
    name and not as the ordinary lower-case word."""
    if value.lower() in EVERYDAY_WORDS:
        return value != value.lower() and re.search(rf"(?<![\w.-]){re.escape(value)}(?![\w-])", statement) is not None
    return _mentions(statement, value)


def _mentions(text: str, value: str) -> bool:
    return re.search(rf"(?<![\w.-]){re.escape(value)}(?![\w-]|\.\d)", text, re.IGNORECASE) is not None


def _check_claim(claim: Claim, by_id: dict[str, NormalisedEvent], intel_by_id: dict[str, IntelResult],
                 entity_values: set[str], all_ips: set[str]) -> tuple[list[str], list[str]]:
    """Problems and warnings for one claim."""
    problems: list[str] = []
    warnings: list[str] = []
    cid = claim.claim_id
    cited = [*claim.evidence_event_ids, *claim.contradicting_event_ids]
    cited_text = " ".join(
        [_record_text(by_id[i]) for i in cited if i in by_id]
        + [intel_by_id[i].indicator for i in cited if i in intel_by_id])

    # 5. names in the statement must come from the evidence, and from this claim's own records
    for ip in sorted(set(IP_RE.findall(claim.statement))):
        if ip not in all_ips:
            problems.append(f"claim {cid} names IP {ip}, which is not in any log event or lookup")
    named = {v for v in entity_values if _names(claim.statement, v)}
    named |= {ip for ip in IP_RE.findall(claim.statement) if ip in all_ips}
    unsupported = sorted(v for v in named if not _mentions(cited_text, v))
    if unsupported:
        msg = (f"claim {cid} names {', '.join(unsupported)}, but none of the records it cites "
               f"({', '.join(cited) or 'none'}) contain {'it' if len(unsupported) == 1 else 'them'}")
        (problems if claim.claim_type == ClaimType.OBSERVATION else warnings).append(msg)

    # 6. conclusions are inferences
    if claim.claim_type == ClaimType.OBSERVATION:
        word = CONCLUSION_RE.search(claim.statement)
        if word:
            problems.append(f"claim {cid} is labelled an observation but states a conclusion "
                            f"(\"{word.group(0)}\"); make it an inference")

    # 7. a failed lookup proves nothing either way (a recommendation may cite it as the reason to escalate)
    for i in claim.evidence_event_ids if claim.claim_type != ClaimType.RECOMMENDATION else []:
        t = intel_by_id.get(i)
        if t is not None and t.status == IntelStatus.ERROR and not UNKNOWN_WORDS_RE.search(claim.statement):
            problems.append(f"claim {cid} cites {i}, a FAILED lookup for {t.indicator}, as if it had a result; "
                            "a failed lookup means the reputation is unknown")
    return problems, warnings


def _unrelated_warnings(claims: list[Claim], by_id: dict[str, NormalisedEvent]) -> list[str]:
    """Claims that dismiss activity as unrelated although it shares a user or source IP with the incident."""
    def values(group: list[Claim]) -> set[str]:
        cited = [by_id[i] for c in group for i in c.evidence_event_ids if i in by_id]
        return {v for e in cited for v in (e.principal, e.source_ip) if v}

    incident = values([c for c in claims if not UNRELATED_RE.search(c.statement)])
    warnings = []
    for claim in claims:
        shared = sorted(values([claim]) & incident) if UNRELATED_RE.search(claim.statement) else []
        if shared:
            warnings.append(f"claim {claim.claim_id} calls activity unrelated, but {', '.join(shared)} also "
                            f"appear{'s' if len(shared) == 1 else ''} in the records of the incident; the logs do not "
                            "prove there is no link, so check it before deciding")
    return warnings


def check_claims(claims: list[Claim], alert: AlertIn, events: list[NormalisedEvent],
                 intel: list[IntelResult]) -> dict[str, list[str]]:
    """Phase 3: the claim checks on their own, for the five-agent Verifier, which runs before any report
    exists. Returns {claim_id: problems}; an empty list means the claim passed."""
    by_id = {e.event_id: e for e in events}
    intel_by_id = {t.intel_id: t for t in intel}
    entity_values = {v for e in events for v in (e.principal, e.asset_id) if v}
    entity_values |= {e.source_ip for e in events if e.source_ip and ":" in e.source_ip}  # IPv6
    entity_values |= {v for v in (alert.user, alert.host) if v}
    all_ips = {v for v in known_values(alert, events, intel) if IP_RE.fullmatch(v)}
    out = {}
    for claim in claims:
        problems = [f"claim {claim.claim_id} cites {i}, which does not exist in the evidence"
                    for i in (*claim.evidence_event_ids, *claim.contradicting_event_ids)
                    if i not in by_id and i not in intel_by_id]
        if not claim.evidence_event_ids and claim.claim_type != ClaimType.RECOMMENDATION:
            problems.append(f"claim {claim.claim_id} cites no record")
        problems += _check_claim(claim, by_id, intel_by_id, entity_values, all_ips)[0]
        out[claim.claim_id] = problems
    return out


def _unlisted_failures(unknowns: list[str], intel: list[IntelResult],
                       unavailable_sources: dict[str, str] | None) -> tuple[list[IntelResult], list[str]]:
    """Failed lookups and unavailable log sources that the unknowns do not mention."""
    text = " ".join(unknowns)
    lookups = [t for t in intel if t.status == IntelStatus.ERROR
               and not (_mentions(text, t.indicator) or _mentions(text, t.intel_id))]
    sources = [s for s in unavailable_sources or {}
               if not (re.search(re.escape(s.replace("_log", "").replace("_", " ")), text, re.IGNORECASE)
                       or "unavailable" in text.lower())]
    return lookups, sources


def missing_unknowns(unknowns: list[str], intel: list[IntelResult],
                     unavailable_sources: dict[str, str] | None = None) -> list[str]:
    """Phase 3: the lines that check 8 would miss, written by code because code knows what failed."""
    lookups, sources = _unlisted_failures(unknowns, intel, unavailable_sources)
    return ([f"Reputation of {t.indicator} is unknown: lookup {t.intel_id} failed" for t in lookups]
            + [f"{s} unavailable: it could not be searched" for s in sources])


def check_evidence(result: AgentResult, alert: AlertIn, events: list[NormalisedEvent],
                   intel: list[IntelResult], unavailable_sources: dict[str, str] | None = None) -> EvidenceCheck:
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
    known = known_values(alert, events, intel)
    if action.action_type not in NO_TARGET_ACTIONS and action.target not in known:
        problems.append(f"action target {action.target!r} does not appear in the evidence")

    entities = result.affected_entities
    for kind, values in (("user", entities.users), ("host", entities.hosts), ("IP", entities.ips)):
        for value in values:
            if value not in known:
                problems.append(f"affected {kind} {value!r} does not appear in the evidence")

    warnings = []

    # Day 10: claim by claim
    intel_by_id = {t.intel_id: t for t in intel}
    entity_values = {v for e in events for v in (e.principal, e.asset_id) if v}
    entity_values |= {e.source_ip for e in events if e.source_ip and ":" in e.source_ip}  # IPv6
    entity_values |= {v for v in (alert.user, alert.host) if v}
    all_ips = {v for v in known if IP_RE.fullmatch(v)}
    flagged = []
    for claim in result.claims:
        claim_problems, claim_warnings = _check_claim(claim, by_id, intel_by_id, entity_values, all_ips)
        problems += claim_problems
        warnings += claim_warnings
        if claim_problems:
            flagged.append(claim.claim_id)

    warnings += _unrelated_warnings(result.claims, by_id)

    # 8. what failed must be listed as unknown
    lookups, sources = _unlisted_failures(result.unknowns, intel, unavailable_sources)
    problems += [f"the lookup {t.intel_id} for {t.indicator} failed, but unknowns do not say its "
                 "reputation is unknown" for t in lookups]
    problems += [f"the {source} could not be searched, but unknowns do not mention it" for source in sources]

    # 9. a target action needs a claim behind it
    if action.action_type not in NO_TARGET_ACTIONS and action.target in known:
        backed = any(
            _mentions(" ".join([_record_text(by_id[i]) for i in c.evidence_event_ids if i in by_id]
                               + [intel_by_id[i].indicator for i in c.evidence_event_ids if i in intel_by_id]),
                      action.target)
            for c in result.claims)
        if not backed:
            problems.append(f"no claim cites a record containing the action target {action.target!r}")

    # the alert's own events should be in the report
    matched = alert.raw.get("matched_events") if isinstance(alert.raw, dict) else None
    if isinstance(matched, list):
        uncited = sorted(i for i in matched if isinstance(i, str) and i in by_id and i not in cited)
        if uncited:
            listed = ", ".join(uncited[:10]) + (f" and {len(uncited) - 10} more" if len(uncited) > 10 else "")
            warnings.append(f"the alert matched {listed}, but the report does not cite "
                            f"{'it' if len(uncited) == 1 else 'them'}")

    contradicted = [c.claim_id for c in result.claims if c.contradicting_event_ids]
    if result.confidence == Confidence.HIGH and contradicted:
        warnings.append(f"the agent says HIGH confidence, but claims {', '.join(contradicted)} have evidence "
                        "against them; read the contradicting events before deciding")
    for where in find_injection_attempts(alert, events):
        warnings.append(f"possible prompt injection: {where} contains text that gives instructions to the AI; "
                        "it was treated as data only, and policy checks still apply")

    return EvidenceCheck(valid=not problems, cited_event_ids=sorted(cited), missing_event_ids=missing,
                         problems=problems, warnings=warnings, flagged_claim_ids=flagged)
