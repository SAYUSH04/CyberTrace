"""Day 17: read alerts from a real Wazuh SIEM manager.

The lab's Wazuh manager (lab/docker-compose.yml, profile "wazuh") receives the
lab server's auth log over syslog and applies Wazuh's own rules: one Wazuh alert
per log line (e.g. 5760 "sshd: authentication failed"), plus correlation rules
such as 5763 "sshd: brute force" (level 10) and 40112 "Multiple authentication
failures followed by a success" (level 12).

CyberTrace uses Wazuh two ways:
  - as a LOG SOURCE: every Wazuh alert becomes a NormalisedEvent (E30001, ...)
  - as an ALERT SOURCE: high-level alerts (level >= WAZUH_MIN_LEVEL) open cases,
    one case per attacking IP and burst, using the strongest alert

Alerts are read from /var/ossec/logs/alerts/alerts.json, either inside the lab's
Wazuh container (default) or from a file path (WAZUH_ALERTS_FILE) for a Wazuh
installed some other way.
"""

import re
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from ..config import settings
from ..lab.authlog import PATTERNS
from ..lab.docker import run
from ..schemas import AlertIn, NormalisedEvent, Outcome, Severity

WAZUH_SOURCE = "wazuh"
FIRST_ID = 30000
BURST = timedelta(minutes=10)
SYSLOG_PREFIX = re.compile(r"^\w{3}\s+\d+\s[\d:]{8}\s\S+\s[\w.-]+(?:\[\d+\])?:\s")
NOISE_GROUPS = {"sca", "ossec", "rootcheck", "syscheck"}  # Wazuh's own housekeeping, not activity


def read_alerts_text() -> str:
    if settings.wazuh_alerts_file:
        return Path(settings.wazuh_alerts_file).read_text(encoding="utf-8")
    result = run(settings.wazuh_container, ["cat", "/var/ossec/logs/alerts/alerts.json"])
    if not result.ok:
        raise RuntimeError(f"could not read Wazuh alerts: {result.output.strip()}")
    return result.output


def parse_alerts(text: str) -> list[tuple[int, dict]]:
    """(line number, alert) for each activity alert."""
    import json

    out = []
    for number, line in enumerate(text.splitlines(), start=1):
        try:
            alert = json.loads(line)
            groups = set(alert["rule"]["groups"])
        except (ValueError, KeyError, TypeError):
            continue
        if groups & NOISE_GROUPS:
            continue
        out.append((number, alert))
    return out


def _timestamp(alert: dict) -> datetime:
    return datetime.strptime(alert["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(UTC)


def _event_type(alert: dict, message: str) -> tuple[str, Outcome]:
    groups = alert["rule"]["groups"]
    if "sshd" in groups or alert.get("decoder", {}).get("parent") == "sshd" or alert.get("decoder", {}).get("name") == "sshd":
        for pattern, event_type, outcome in PATTERNS:  # same wording as the lab's auth.log parser
            if pattern.match(message):
                return event_type, outcome
    if "pam" in groups:
        if "authentication_failed" in groups or "authentication_failures" in groups:
            return "pam_auth_failure", Outcome.FAILURE
        return "pam_session", Outcome.SUCCESS
    return "wazuh_alert", Outcome.UNKNOWN


def to_event(number: int, alert: dict) -> NormalisedEvent:
    rule, data = alert["rule"], alert.get("data", {})
    full_log = alert.get("full_log", "")
    message = SYSLOG_PREFIX.sub("", full_log)
    event_type, outcome = _event_type(alert, message)
    return NormalisedEvent(
        event_id=f"E{FIRST_ID + number}", timestamp=_timestamp(alert), source="wazuh", event_type=event_type,
        outcome=outcome, principal=data.get("dstuser") or data.get("srcuser"),
        asset_id=alert.get("predecoder", {}).get("hostname") or alert.get("agent", {}).get("name"),
        source_ip=data.get("srcip"), process=alert.get("predecoder", {}).get("program_name"),
        message=f"{message} [Wazuh rule {rule['id']}, level {rule['level']}: {rule['description']}]",
        severity_original=str(rule["level"]),
        raw={"wazuh_id": alert.get("id"), "rule_id": rule["id"], "level": rule["level"], "groups": rule["groups"],
             "mitre": rule.get("mitre", {}).get("id", []), "full_log": full_log},
        ingestion_time=datetime.now(UTC))


def wazuh_events() -> list[NormalisedEvent]:
    return sorted((to_event(n, a) for n, a in parse_alerts(read_alerts_text())), key=lambda e: e.timestamp)


def _severity(level: int) -> Severity:
    if level >= 12:
        return Severity.CRITICAL if level >= 14 else Severity.HIGH
    if level >= 7:
        return Severity.MEDIUM
    return Severity.LOW if level >= 4 else Severity.INFO


def alerts_for_cases(events: list[NormalisedEvent]) -> list[AlertIn]:
    """One CyberTrace alert per IP and burst, built from the strongest Wazuh alert in it."""
    strong = [e for e in events if int(e.raw["level"]) >= settings.wazuh_min_level]
    groups: dict[str, list[list[NormalisedEvent]]] = defaultdict(list)
    for e in strong:
        key = e.source_ip or e.asset_id or "?"
        if groups[key] and e.timestamp - groups[key][-1][-1].timestamp <= BURST:
            groups[key][-1].append(e)
        else:
            groups[key].append([e])
    alerts = []
    for bursts in groups.values():
        for burst in bursts:
            top = max(burst, key=lambda e: (int(e.raw["level"]), e.timestamp))
            start, end = burst[0].timestamp - BURST, burst[-1].timestamp
            related = [e for e in events if start <= e.timestamp <= end + timedelta(seconds=5)
                       and (e.source_ip == top.source_ip if top.source_ip else e.asset_id == top.asset_id)
                       and e.event_type in ("failed_login", "successful_login", "invalid_user")]
            first_strong = burst[0]
            rule_desc = top.message.rsplit(": ", 1)[-1].rstrip("]")
            alerts.append(AlertIn(
                alert_id=f"WAZUH-{first_strong.raw['wazuh_id']}", source="wazuh",
                rule_name=f"Wazuh {top.raw['rule_id']}: {rule_desc}",
                description=(f"Wazuh raised {len(burst)} alert(s) of level {settings.wazuh_min_level}+ for "
                             f"{top.source_ip or top.asset_id} on {top.asset_id}; strongest: rule {top.raw['rule_id']} "
                             f"level {top.raw['level']} ({rule_desc})."),
                timestamp=top.timestamp, severity=_severity(int(top.raw["level"])),
                user=top.principal, host=top.asset_id, source_ip=top.source_ip,
                raw={"rule_id": "WAZUH", "wazuh_rules": sorted({e.raw["rule_id"] for e in burst}),
                     "wazuh_mitre": sorted({m for e in burst for m in e.raw["mitre"]}),
                     "matched_events": sorted({e.event_id for e in related} | {e.event_id for e in burst},
                                              key=lambda i: int(i[1:]))}))
    return sorted(alerts, key=lambda a: a.timestamp)
