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
