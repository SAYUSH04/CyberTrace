"""Detection rules for this computer's own events, standing in for a SIEM. Plain code, no AI.

HOST-LOGON-GUESS   5 or more failed logons within 5 minutes, from one address or on one account
HOST-ACCOUNT       a new user account, or an account given administrator rights
HOST-MALWARE       Microsoft Defender detected something
HOST-LOG-CLEARED   the Windows security log was cleared
"""

from collections import defaultdict
from datetime import timedelta

from ..lab.detect import FOLLOW_UP, THRESHOLD, WINDOW, _bursts
from ..schemas import AlertIn, NormalisedEvent, Severity

GROUP = timedelta(minutes=10)
SINGLE = {
    "user_created": ("HOST-ACCOUNT", "New user account", Severity.MEDIUM),
    "admin_group_member_added": ("HOST-ACCOUNT", "Account given administrator rights", Severity.HIGH),
    "malware_detected": ("HOST-MALWARE", "Malware detected by Microsoft Defender", Severity.HIGH),
    "log_cleared": ("HOST-LOG-CLEARED", "Windows security log cleared", Severity.HIGH),
}


def _alert(rule_id: str, name: str, severity: Severity, first: NormalisedEvent, top: NormalisedEvent,
           description: str, matched: list[NormalisedEvent]) -> AlertIn:
    return AlertIn(
        alert_id=f"{rule_id}-{first.event_id}", source="cybertrace_host_detector", rule_name=name, description=description,
        timestamp=top.timestamp, severity=severity, user=top.principal, host=top.asset_id, source_ip=top.source_ip,
        raw={"rule_id": rule_id, "kind": top.event_type, "host_os": top.raw.get("os", "linux"),
             "matched_events": [e.event_id for e in matched]})


def _guessing(events: list[NormalisedEvent]) -> list[AlertIn]:
    groups: dict[tuple, list[NormalisedEvent]] = defaultdict(list)
    for e in events:
        if e.event_type in ("failed_login", "invalid_user"):
            groups[(e.asset_id, e.source_ip or f"account {e.principal}")].append(e)
    alerts = []
    for (host, who), failures in groups.items():
        for burst in _bursts(failures):
            if not any(burst[i + THRESHOLD - 1].timestamp - burst[i].timestamp <= WINDOW
                       for i in range(len(burst) - THRESHOLD + 1)):
                continue
            first, last = burst[0], burst[-1]
            users = {e.principal for e in burst if e.principal}
            success = next((e for e in events if e.event_type == "successful_login" and e.asset_id == host
                            and e.source_ip == first.source_ip and (first.source_ip or e.principal in users)
                            and last.timestamp <= e.timestamp <= last.timestamp + FOLLOW_UP), None)
            text = f"{len(burst)} failed logons on {host} from {who if first.source_ip else 'the computer itself, ' + who}"
            if success:
                text += f", followed by a successful logon for {success.principal}"
            # Mistyping your own password at the keyboard and then getting in is everyday life.
            local_success = success is not None and not first.source_ip
            severity = Severity.LOW if local_success else Severity.HIGH if success else Severity.MEDIUM
            alerts.append(_alert("HOST-LOGON-GUESS", "Failed logons followed by a success" if success
                                 else "Password guessing", severity, first, success or last, text + ".",
                                 [*burst, *([success] if success else [])]))
    return alerts


def _single(events: list[NormalisedEvent]) -> list[AlertIn]:
    groups: dict[tuple, list[list[NormalisedEvent]]] = defaultdict(list)
    for e in events:
        if e.event_type not in SINGLE:
            continue
        # a new account that is then made administrator is one story; so are repeated detections of one file
        bursts = groups[(SINGLE[e.event_type][0], e.asset_id, e.file_path or e.principal)]
        if bursts and e.timestamp - bursts[-1][-1].timestamp <= GROUP:
            bursts[-1].append(e)
        else:
            bursts.append([e])
    alerts = []
    for bursts in groups.values():
        for burst in bursts:
            top = max(burst, key=lambda e: (SINGLE[e.event_type][2] == Severity.HIGH, e.timestamp))
            rule_id, name, severity = SINGLE[top.event_type]
            alerts.append(_alert(rule_id, name, severity, burst[0], top,
                                 f"{top.message} on {top.asset_id}.", burst))
    return alerts


def detect(events: list[NormalisedEvent]) -> list[AlertIn]:
    events = sorted(events, key=lambda e: e.timestamp)
    return sorted(_guessing(events) + _single(events), key=lambda a: a.timestamp)
