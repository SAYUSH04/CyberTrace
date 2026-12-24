"""Read sign-in and account events from this computer's Linux log: journald, or /var/log/auth.log without it.

Command lines run with sudo can contain passwords, so only the program's path is kept.
"""

import hashlib
import json
import re
import shutil
import socket
import subprocess
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from ..lab.authlog import PATTERNS
from ..schemas import NormalisedEvent, Outcome
from ..tools.net import clean_ip

AUTH_LOG = Path("/var/log/auth.log")
PROGRAMS = ("sshd", "sshd-session", "sudo", "su", "useradd", "userdel", "usermod", "gpasswd", "login")
ADMIN_GROUPS = {"sudo", "wheel", "admin", "root", "docker"}
SUDO_ARGS_RE = re.compile(r"(COMMAND=\S+).*", re.DOTALL)
# "2026-12-24T10:00:00.1+05:30 host sudo[1]: text" or the older "Dec 24 10:00:00 host sudo[1]: text"
LINE_RE = re.compile(r"^(?P<ts>\d{4}-\S+|\w{3}\s+\d+ [\d:]{8}) (?P<host>\S+) (?P<proc>[\w.-]+)(?:\[\d+\])?: (?P<msg>.*)$")

RULES = [
    (re.compile(r"pam_unix\((?:sudo|su|login)(?:-l)?:auth\): authentication failure;.* user=(?P<user>\S+)"),
     "failed_login", Outcome.FAILURE),
    (re.compile(r"^\s*(?P<user>\S+) : (?:user NOT in sudoers|command not allowed)"), "sudo_denied", Outcome.FAILURE),
    (re.compile(r"^\s*(?P<user>\S+) : TTY=.*COMMAND="), "privileged_command", Outcome.SUCCESS),
    (re.compile(r"^new user: name=(?P<user>[^,\s]+)"), "user_created", Outcome.SUCCESS),
    (re.compile(r"^delete user '(?P<user>[^']+)'"), "user_deleted", Outcome.SUCCESS),
    (re.compile(r"^add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"), "group_member_added", Outcome.SUCCESS),
    (re.compile(r"^user (?P<user>\S+) added by \S+ to group (?P<group>\S+)"), "group_member_added", Outcome.SUCCESS),
]


def parse(host: str, program: str, message: str, at: datetime) -> NormalisedEvent | None:
    rules = PATTERNS if program.startswith("sshd") else RULES
    for pattern, event_type, outcome in rules:
        m = pattern.search(message)
        if not m:
            continue
        fields = m.groupdict()
        if fields.get("group") in ADMIN_GROUPS:
            event_type = "admin_group_member_added"
        raw = {"os": "linux", "program": program}
        if fields.get("group"):
            raw["group"] = fields["group"]
        return NormalisedEvent(
            event_id="E0", timestamp=at.astimezone(UTC), source="linux_auth_log", event_type=event_type, outcome=outcome,
            principal=fields.get("user") or None, asset_id=host, source_ip=clean_ip(fields.get("ip")), process=program,
            message=SUDO_ARGS_RE.sub(r"\1", message.strip()), raw=raw, ingestion_time=datetime.now(UTC))
    return None


def _journal(since: datetime) -> tuple[list[tuple[str, NormalisedEvent]], str | None] | None:
    """Events and a problem, or None when this computer has no journal."""
    if not shutil.which("journalctl"):
        return None
    command = ["journalctl", "-o", "json", "--no-pager", f"--since=@{int(since.timestamp())}",
               *(f"--identifier={p}" for p in PROGRAMS)]
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    if "No journal files" in done.stderr or (done.returncode != 0 and not done.stdout):
        return None
    events = []
    for line in done.stdout.splitlines():
        try:
            r = json.loads(line)
            message, at = r["MESSAGE"], datetime.fromtimestamp(int(r["__REALTIME_TIMESTAMP"]) / 1e6, UTC)
        except (ValueError, KeyError):
            continue
        if not isinstance(message, str):  # journald gives bytes as a list when the text is not valid UTF-8
            continue
        event = parse(r.get("_HOSTNAME") or socket.gethostname(), r.get("SYSLOG_IDENTIFIER", ""), message, at)
        if event:
            events.append(("j:" + hashlib.sha1(r["__CURSOR"].encode()).hexdigest(), event))
    problem = None
    if "not seeing messages from other users" in done.stderr:
        problem = "no permission for other users' messages; run: sudo usermod -aG adm $USER, then sign in again"
    return events, problem


def _line_time(text: str, now: datetime) -> datetime | None:
    try:
        at = datetime.fromisoformat(text)
    except ValueError:
        # The old format has no year or timezone. It is this computer's own log, so both are its own.
        at = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
        if at.astimezone() > now.astimezone():
            at = at.replace(year=now.year - 1)
    return at.astimezone(UTC)


def parse_auth_log(text: str, since: datetime, now: datetime | None = None) -> list[tuple[str, NormalisedEvent]]:
    now = now or datetime.now(UTC)
    events, repeats = [], Counter()
    for line in text.splitlines():
        m = LINE_RE.match(line)
        if not m:
            continue
        repeats[line] += 1  # two identical lines in one second are two events
        try:
            at = _line_time(m["ts"], now)
        except ValueError:
            continue
        if m["proc"] not in PROGRAMS or at < since:
            continue
        event = parse(m["host"], m["proc"], m["msg"], at)
        if event:
            events.append(("f:" + hashlib.sha1(f"{line}#{repeats[line]}".encode()).hexdigest(), event))
    return events


def read(since: datetime) -> tuple[list[tuple[str, NormalisedEvent]], dict[str, str]]:
    """-> ((uid, event) pairs, logs that could not be read and why)."""
    journal = _journal(since)
    if journal is not None and (journal[0] or not AUTH_LOG.exists()):
        events, problem = journal
        return events, {"Linux journal": problem} if problem else {}
    try:
        return parse_auth_log(AUTH_LOG.read_text(encoding="utf-8", errors="replace"), since), {}
    except FileNotFoundError:
        return [], {"Linux sign-in log": "this computer has no systemd journal and no /var/log/auth.log"}
    except PermissionError:
        return [], {"Linux sign-in log": "no permission; run: sudo usermod -aG adm $USER, then sign in again"}
