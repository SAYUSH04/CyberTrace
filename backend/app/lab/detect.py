"""A small detection rule over the lab's auth.log, standing in for a SIEM rule.

LAB-SSH-BRUTE: at least THRESHOLD failed SSH logins from one IP within WINDOW.
If the same IP then logs in successfully within FOLLOW_UP, the alert says so
and its severity is high.
"""

from collections import Counter, defaultdict
from datetime import timedelta

from ..schemas import AlertIn, NormalisedEvent, Severity

THRESHOLD = 5
WINDOW = timedelta(minutes=5)
FOLLOW_UP = timedelta(minutes=10)


def _bursts(failures: list[NormalisedEvent]) -> list[list[NormalisedEvent]]:
    """Split one IP's failures into bursts: a gap longer than WINDOW starts a new burst."""
    bursts: list[list[NormalisedEvent]] = []
    for e in failures:
        if bursts and e.timestamp - bursts[-1][-1].timestamp <= WINDOW:
            bursts[-1].append(e)
        else:
            bursts.append([e])
    return bursts


def detect_brute_force(events: list[NormalisedEvent]) -> list[AlertIn]:
    by_ip: dict[str, list[NormalisedEvent]] = defaultdict(list)
    for e in sorted(events, key=lambda e: e.timestamp):
        if e.event_type == "failed_login" and e.source_ip:
            by_ip[e.source_ip].append(e)

    alerts = []
    for ip, failures in by_ip.items():
        for burst in _bursts(failures):
            # The rule needs THRESHOLD failures inside one WINDOW, not just a long slow burst.
            if not any(burst[i + THRESHOLD - 1].timestamp - burst[i].timestamp <= WINDOW
                       for i in range(len(burst) - THRESHOLD + 1)):
                continue
            first, last = burst[0], burst[-1]
            success = next((e for e in events if e.event_type == "successful_login" and e.source_ip == ip
                            and last.timestamp <= e.timestamp <= last.timestamp + FOLLOW_UP), None)
            users = Counter(e.principal for e in burst if e.principal)
            user = success.principal if success else (users.most_common(1)[0][0] if users else None)
            host = first.asset_id
            minutes = max(1, round((last.timestamp - first.timestamp).total_seconds() / 60))
            description = f"{len(burst)} failed SSH logins on {host} from {ip} within {minutes} minute(s)"
            if success:
                description += f", followed by a successful login for {success.principal} from the same IP"
            matched = [e.event_id for e in burst] + ([success.event_id] if success else [])
            alerts.append(AlertIn(
                alert_id=f"LAB-SSH-{ip}-{first.timestamp:%Y%m%dT%H%M%S}",
                source="cybertrace_lab_detector",
                rule_name="Multiple failed SSH logins followed by success" if success else "SSH password guessing",
                description=description + ".",
                timestamp=(success or last).timestamp,
                severity=Severity.HIGH if success else Severity.MEDIUM,
                user=user, host=host, source_ip=ip,
                raw={"rule_id": "LAB-SSH-BRUTE",
                     "threshold": f"{THRESHOLD} failures / {int(WINDOW.total_seconds() // 60)} min from one IP",
                     "matched_events": matched}))
    return sorted(alerts, key=lambda a: a.timestamp)


# ---------- Day 15: programs and files in hidden or temporary folders ----------

TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")


def suspicious_path(path: str | None) -> bool:
    """A program in a temp folder or a hidden folder (/home/alice/.x/run) is a classic malware sign."""
    if not path:
        return False
    folders = path.split("/")[1:-1]
    return path.startswith(TEMP_DIRS) or any(f.startswith(".") for f in folders)


def detect_suspicious_programs(events: list[NormalisedEvent]) -> list[AlertIn]:
    """LAB-EXEC-TMP: a program started from a temp/hidden folder (high).
    LAB-FILE-TMP: an executable file appeared there but has not run (medium)."""
    alerts = []
    started_paths = set()
    for e in events:
        if e.event_type != "process_start" or not suspicious_path(e.file_path) or e.file_path in started_paths:
            continue
        started_paths.add(e.file_path)
        files = [f.event_id for f in events if f.event_type == "file_created" and f.file_path == e.file_path]
        alerts.append(AlertIn(
            alert_id=f"LAB-EXEC-{e.process}-{e.timestamp:%Y%m%dT%H%M%S}", source="cybertrace_lab_detector",
            rule_name="Program started from a hidden or temporary folder",
            description=f"{e.process} started on {e.asset_id} as {e.principal} from {e.file_path}.",
            timestamp=e.timestamp, severity=Severity.HIGH, user=e.principal, host=e.asset_id,
            raw={"rule_id": "LAB-EXEC-TMP", "path": e.file_path, "process": e.process,
                 "matched_events": [*files, e.event_id]}))
    for f in events:
        if (f.event_type == "file_created" and suspicious_path(f.file_path) and f.raw.get("executable")
                and f.file_path not in started_paths):
            started_paths.add(f.file_path)
            alerts.append(AlertIn(
                alert_id=f"LAB-FILE-{f.timestamp:%Y%m%dT%H%M%S}-{f.event_id}", source="cybertrace_lab_detector",
                rule_name="Executable file dropped in a hidden or temporary folder",
                description=f"New executable {f.file_path} on {f.asset_id}, owned by {f.principal}; it has not run yet.",
                timestamp=f.timestamp, severity=Severity.MEDIUM, user=f.principal, host=f.asset_id,
                raw={"rule_id": "LAB-FILE-TMP", "path": f.file_path, "matched_events": [f.event_id]}))
    return alerts


def detect_all(events: list[NormalisedEvent]) -> list[AlertIn]:
    return sorted(detect_brute_force(events) + detect_suspicious_programs(events), key=lambda a: a.timestamp)
