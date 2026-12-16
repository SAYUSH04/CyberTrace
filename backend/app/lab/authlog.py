"""Turn the lab server's real /var/log/auth.log into NormalisedEvents.

Each line looks like:
    2026-12-16T19:06:06.484549+00:00 lab-server-01 sshd[31]: Failed password for alice from 198.51.100.66 port 35162 ssh2

Only lines that matter for an investigation become events; the rest (PAM noise,
"Server listening") are skipped. The original line is kept in raw["line"].
Event IDs come from the line number (line 7 -> E10007), so the same line always
gets the same ID while the log is not reset.
"""

import re
from datetime import UTC, datetime

from ..schemas import NormalisedEvent, Outcome
from .docker import on_target

LINE_RE = re.compile(r"^(?P<ts>\S+) (?P<host>\S+) (?P<proc>[\w.-]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
IP = r"(?P<ip>[0-9a-fA-F:.]+)"

# (pattern, event_type, outcome). The first pattern that matches wins.
PATTERNS = [
    (re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {IP} port (?P<port>\d+)"),
     "successful_login", Outcome.SUCCESS),
    (re.compile(rf"^Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from {IP} port (?P<port>\d+)"),
     "failed_login", Outcome.FAILURE),
    (re.compile(rf"^Invalid user (?P<user>\S*) from {IP} port (?P<port>\d+)"),
     "invalid_user", Outcome.FAILURE),
    (re.compile(r"^User (?P<user>\S+) not allowed because account is locked"),
     "login_denied_locked", Outcome.FAILURE),
    (re.compile(r"^pam_unix\(sshd:session\): session opened for user (?P<user>[^\s(]+)"),
     "session_opened", Outcome.SUCCESS),
    (re.compile(r"^pam_unix\(sshd:session\): session closed for user (?P<user>[^\s(]+)"),
     "session_closed", Outcome.SUCCESS),
    # A connection that reached sshd and closed before any login attempt (e.g. a port probe).
    (re.compile(rf"^Connection closed by {IP} port (?P<port>\d+)"), "ssh_connection", Outcome.UNKNOWN),
]

FIRST_ID = 10000  # line 1 -> E10001


def parse_auth_log(text: str, ingested_at: datetime | None = None) -> list[NormalisedEvent]:
    ingested_at = ingested_at or datetime.now(UTC)
    events = []
    for number, line in enumerate(text.splitlines(), start=1):
        m = LINE_RE.match(line.strip())
        if not m or not m["proc"].startswith("sshd"):
            continue
        try:
            ts = datetime.fromisoformat(m["ts"])
        except ValueError:
            continue
        if ts.tzinfo is None:
            continue  # never guess a timezone
        for pattern, event_type, outcome in PATTERNS:
            p = pattern.match(m["msg"])
            if not p:
                continue
            fields = p.groupdict()
            raw = {"line": line, "line_number": number, "pid": m["pid"]}
            if fields.get("port"):
                raw["port"] = int(fields["port"])
            if fields.get("invalid"):
                raw["invalid_user"] = True
            if fields.get("method"):
                raw["method"] = fields["method"]
            events.append(NormalisedEvent(
                event_id=f"E{FIRST_ID + number}", timestamp=ts.astimezone(UTC), source="auth.log",
                event_type=event_type, outcome=outcome, principal=fields.get("user") or None,
                asset_id=m["host"], source_ip=fields.get("ip"), process="sshd", message=m["msg"], raw=raw,
                ingestion_time=ingested_at))
            break
    return events


def read_auth_log() -> str:
    """The whole auth.log from the lab server (raises LabUnavailable if the lab is down)."""
    result = on_target("cat", "/var/log/auth.log")
    if not result.ok:
        raise RuntimeError(f"could not read /var/log/auth.log: {result.output.strip()}")
    return result.output


def lab_events() -> list[NormalisedEvent]:
    """auth.log plus the endpoint sensor's log (Day 15), oldest first."""
    from .sensor import parse_sensor_log, read_sensor_log

    return sorted(parse_auth_log(read_auth_log()) + parse_sensor_log(read_sensor_log()), key=lambda e: e.timestamp)
