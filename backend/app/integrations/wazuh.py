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
from ..tools.net import clean_ip

WAZUH_SOURCE = "wazuh"
FIRST_ID = 30000
BURST = timedelta(minutes=10)
SYSLOG_PREFIX = re.compile(r"^\w{3}\s+\d+\s[\d:]{8}\s\S+\s[\w.-]+(?:\[\d+\])?:\s")
NOISE_GROUPS = {"sca", "ossec", "rootcheck", "syscheck"}  # Wazuh's own housekeeping, not activity

# Day 24: Windows events from Wazuh agents on real laptops (Security and Defender channels), by event ID.
WINDOWS_EVENTS = {
    "4625": ("failed_login", Outcome.FAILURE),
    "4624": ("successful_login", Outcome.SUCCESS),
    "4740": ("account_locked_out", Outcome.UNKNOWN),
    "4720": ("user_created", Outcome.SUCCESS),
    "4726": ("user_deleted", Outcome.SUCCESS),
    "4728": ("group_member_added", Outcome.SUCCESS),
    "4732": ("group_member_added", Outcome.SUCCESS),
    "4756": ("group_member_added", Outcome.SUCCESS),
    "1116": ("malware_detected", Outcome.UNKNOWN),
    "1117": ("malware_action_taken", Outcome.SUCCESS),
}
# Opens a case even below WAZUH_MIN_LEVEL: rare on a laptop and worth a look every time.
ALWAYS_CASE = {"user_created", "malware_detected"}
WINDOWS_CASE_KINDS = {"user_created", "admin_group_member_added", "malware_detected"}
CASE_CONTEXT = (*WINDOWS_CASE_KINDS, "malware_action_taken", "account_locked_out")
ADMIN_GROUPS = {"administrators", "domain admins", "enterprise admins", "remote desktop users"}
# Day 28: other kinds of real alerts, by Wazuh rule group (the first that matches wins)
GROUP_EVENTS = (("sudo", "privileged_command"), ("adduser", "user_created"), ("web", "http_request"),
                ("ids", "network_alert"), ("sysmon", "process_event"), ("rootkit", "malware_detected"))


def read_alerts_text() -> str:
    if settings.wazuh_alerts_file:
        return Path(settings.wazuh_alerts_file).read_text(encoding="utf-8")
    result = run(settings.wazuh_container, ["cat", "/var/ossec/logs/alerts/alerts.json"])
    if not result.ok:
        raise RuntimeError(f"could not read Wazuh alerts: {result.output.strip()}")
    return result.output


ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"


def read_new_alerts(tail: dict[str, tuple[str, int]]) -> tuple[str, bool]:
    """tail: file -> (inode, bytes already read), updated here. Returns (the lines added since the last call, True if this is the whole file). Day 28: with real laptops the file
    grows to many megabytes a day, so only its new end is read. Wazuh starts a new file every midnight."""
    path = settings.wazuh_alerts_file or ALERTS_PATH
    if settings.wazuh_alerts_file:
        info = Path(path).stat()
        inode, size = str(info.st_ino), info.st_size
    else:
        result = run(settings.wazuh_container, ["stat", "-c", "%i %s", path])
        if not result.ok:
            raise RuntimeError(f"could not read Wazuh alerts: {result.output.strip()}")
        inode, size = result.output.split()[0], int(result.output.split()[1])
    key = f"{settings.wazuh_container}:{path}"
    old_inode, offset = tail.get(key, ("", 0))
    if inode != old_inode or size < offset:
        offset = 0
    if size == offset:
        return "", offset == 0
    if settings.wazuh_alerts_file:
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read()
    else:
        result = run(settings.wazuh_container, ["tail", "-c", f"+{offset + 1}", path], timeout=60)
        if not result.ok:
            raise RuntimeError(f"could not read Wazuh alerts: {result.output.strip()}")
        data = result.output.encode("utf-8")
    data = data[:data.rfind(b"\n") + 1]  # a half-written last line is read next time
    tail[key] = (inode, offset + len(data))
    return data.decode("utf-8", "replace"), offset == 0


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


def _win(alert: dict) -> tuple[dict, dict]:
    win = (alert.get("data") or {}).get("win") or {}
    return win.get("system") or {}, win.get("eventdata") or {}


def is_windows(alert: dict) -> bool:
    return bool((alert.get("data") or {}).get("win")) or "windows" in alert["rule"]["groups"]


def _event_type(alert: dict, message: str) -> tuple[str, Outcome]:
    groups = alert["rule"]["groups"]
    if is_windows(alert):
        system, data = _win(alert)
        if system.get("providerName") == "CyberTrace":  # Day 27: the laptop's report on an action we sent
            return "cybertrace_action_report", Outcome.SUCCESS if alert["rule"]["id"] == "100200" else Outcome.FAILURE
        event_type, outcome = WINDOWS_EVENTS.get(str(system.get("eventID", "")), ("windows_event", Outcome.UNKNOWN))
        if event_type == "group_member_added" and str(data.get("targetUserName", "")).lower() in ADMIN_GROUPS:
            event_type = "admin_group_member_added"
        return event_type, outcome
    if "sshd" in groups or alert.get("decoder", {}).get("parent") == "sshd" or alert.get("decoder", {}).get("name") == "sshd":
        for pattern, event_type, outcome in PATTERNS:  # same wording as the lab's auth.log parser
            if pattern.match(message):
                return event_type, outcome
    if "pam" in groups:
        if "authentication_failed" in groups or "authentication_failures" in groups:
            return "pam_auth_failure", Outcome.FAILURE
        return "pam_session", Outcome.SUCCESS
    for group, event_type in GROUP_EVENTS:
        if group in groups:
            return event_type, Outcome.FAILURE if "failed" in message.lower() else Outcome.UNKNOWN
    return "wazuh_alert", Outcome.UNKNOWN


def to_event(number: int, alert: dict) -> NormalisedEvent:
    rule, data = alert["rule"], alert.get("data", {})
    full_log = alert.get("full_log", "")
    message = SYSLOG_PREFIX.sub("", full_log)
    event_type, outcome = _event_type(alert, message)
    principal = data.get("dstuser") or data.get("srcuser")
    source_ip, host, process, file_path = data.get("srcip"), None, alert.get("predecoder", {}).get("program_name"), None
    if is_windows(alert):
        system, win = _win(alert)
        account = win.get("targetUserName")
        if event_type in ("group_member_added", "admin_group_member_added"):
            member = str(win.get("memberName") or "").split(",")[0].removeprefix("CN=")
            member = "" if member == "-" else member  # Windows writes "-" for local groups and gives only the SID
            account = member or win.get("memberSid")  # targetUserName is the group here
        principal = account or win.get("subjectUserName") or win.get("detection User")
        source_ip = clean_ip(win.get("ipAddress"))
        host = alert.get("agent", {}).get("name") or system.get("computer")
        process = win.get("processName") or win.get("process Name") or None
        file_path = str(win.get("path") or "").removeprefix("file:_") or None
        message = system.get("message", "").strip('"').split("\r\n")[0] or rule["description"]
        if event_type == "admin_group_member_added":
            message += f" (group {win.get('targetUserName')})"
        if event_type == "malware_detected":
            message += f" ({win.get('threat Name') or win.get('threatName') or 'unknown threat'})"
    # Windows alerts often repeat the message as the rule's description: say it once
    rule_text = f"Wazuh rule {rule['id']}, level {rule['level']}"
    if message != rule["description"]:
        rule_text += f": {rule['description']}"
    return NormalisedEvent(
        event_id=f"E{FIRST_ID + number}", timestamp=_timestamp(alert), source="wazuh", event_type=event_type,
        outcome=outcome, principal=principal,
        asset_id=host or alert.get("predecoder", {}).get("hostname") or alert.get("agent", {}).get("name"),
        source_ip=source_ip, destination=data.get("dstip") or None, process=process, file_path=file_path,
        message=f"{message} [{rule_text}]",
        severity_original=str(rule["level"]),
        raw={"wazuh_id": alert.get("id"), "rule_id": rule["id"], "level": rule["level"], "groups": rule["groups"],
             "mitre": rule.get("mitre", {}).get("id", []), "full_log": full_log,
             **({"url": data["url"]} if data.get("url") else {}),
             **({"target_sid": _win(alert)[1]["targetSid"]} if _win(alert)[1].get("targetSid") else {}),
             "os": "windows" if is_windows(alert) else "linux",
             "windows_event_id": str(_win(alert)[0].get("eventID", "")) or None if is_windows(alert) else None},
        ingestion_time=datetime.now(UTC))


def name_sids(events: list[NormalisedEvent]) -> list[NormalisedEvent]:
    """Day 28: Windows names a new group member only by its security ID (S-1-5-...). When the same log shows that
    account being created, use its name: an action needs a name, and so does the reader."""
    names = {e.raw["target_sid"]: e.principal for e in events
             if e.event_type == "user_created" and e.raw.get("target_sid") and e.principal}
    return [e.model_copy(update={"principal": names[e.principal], "raw": {**e.raw, "member_sid": e.principal}})
            if e.principal in names else e for e in events]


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
    strong = [e for e in events if int(e.raw["level"]) >= settings.wazuh_min_level or e.event_type in ALWAYS_CASE
              or e.event_type == "admin_group_member_added"]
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
            top = max(burst, key=lambda e: (e.event_type in WINDOWS_CASE_KINDS, int(e.raw["level"]), e.timestamp))
            start, end = burst[0].timestamp - BURST, burst[-1].timestamp
            related = [e for e in events if start <= e.timestamp <= end + timedelta(seconds=5)
                       and (e.source_ip == top.source_ip if top.source_ip else e.asset_id == top.asset_id)
                       and e.event_type in ("failed_login", "successful_login", "invalid_user", *CASE_CONTEXT)]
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
                raw={"rule_id": "WAZUH", "host_os": top.raw.get("os", "linux"), "kind": top.event_type,
                     "wazuh_rules": sorted({e.raw["rule_id"] for e in burst}),
                     "wazuh_mitre": sorted({m for e in burst for m in e.raw["mitre"]}),
                     "matched_events": sorted({e.event_id for e in related} | {e.event_id for e in burst},
                                              key=lambda i: int(i[1:]))}))
    return sorted(alerts, key=lambda a: a.timestamp)
