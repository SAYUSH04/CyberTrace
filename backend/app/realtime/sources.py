"""Where live alerts come from, and how a new alert becomes a case (shared by buttons and the monitor)."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from weakref import WeakKeyDictionary

from sqlalchemy.orm import Session

from ..config import settings
from ..db import live_events
from ..db import repository as repo
from ..host import collect as host
from ..host.detect import detect
from ..integrations.wazuh import (
    WAZUH_SOURCE,
    alerts_for_cases,
    name_sids,
    parse_alerts,
    read_new_alerts,
    to_event,
)
from ..lab import LAB_SOURCE
from ..lab.authlog import lab_events
from ..lab.detect import detect_all
from ..orchestrator.intake import intake_alert, refresh_alert
from ..origin import HOST_SOURCE
from ..schemas import AlertIn, Case, CaseStatus, NormalisedEvent


@dataclass
class Source:
    name: str  # also the case's log_source
    read: Callable[[], tuple[int, list[AlertIn]]] | None = None  # -> (events, alerts)
    collect: Callable[[Session], tuple[int, list[AlertIn]]] | None = None  # the same, through the event store

    def check(self, session: Session) -> tuple[int, list[AlertIn]]:
        return self.collect(session) if self.collect else self.read()


def read_lab() -> tuple[int, list[AlertIn]]:
    events = lab_events()
    return len(events), detect_all(events)


# How far alerts.json was read, per database: a new database starts from the beginning of the file.
_wazuh_tails: WeakKeyDictionary = WeakKeyDictionary()
SETTLED = timedelta(minutes=20)


def _whole_attacks(alerts: list[AlertIn], events: list[NormalisedEvent], cut: datetime | None) -> list[AlertIn]:
    """Drop alerts whose first events have just left the window: half an attack would look like a new one."""
    if cut is None:
        return alerts
    edge = {e.event_id for e in events if e.timestamp < cut + SETTLED}
    return [a for a in alerts if not edge & _matched(a)]


def collect_wazuh(session: Session) -> tuple[int, list[AlertIn]]:
    """Save Wazuh's new alerts in the event store, then look for cases in the last 48 hours of it."""
    tail = _wazuh_tails.setdefault(session.get_bind(), {})
    text, whole = read_new_alerts(tail)
    pairs = [(str(a["id"]), to_event(n, a)) for n, a in parse_alerts(text) if a.get("id")]
    try:
        live_events.add_events(session, WAZUH_SOURCE, pairs)
        if whole:  # lab.py reset cleared the file: forget the old lab attack, or a new one would join it
            live_events.drop_missing(session, WAZUH_SOURCE, settings.lab_host, {uid for uid, _ in pairs})
    except Exception:
        tail.clear()  # nothing was saved: read the whole file again next time
        raise
    events, cut = live_events.window(session, WAZUH_SOURCE)
    events = name_sids(events)
    return len(events), _whole_attacks(alerts_for_cases(events), events, cut)


def collect_host(session: Session) -> tuple[int, list[AlertIn]]:
    """Day 28: this computer's own Windows and Linux logs."""
    pairs = host.read_new()
    try:
        live_events.add_events(session, HOST_SOURCE, pairs)
    except Exception:
        host.reset()
        raise
    events, cut = live_events.window(session, HOST_SOURCE)
    return len(events), _whole_attacks(detect(events), events, cut)


SOURCES = [Source(HOST_SOURCE, collect=collect_host), Source(LAB_SOURCE, read_lab),
           Source(WAZUH_SOURCE, collect=collect_wazuh)]


UNDECIDED = {CaseStatus.RECEIVED, CaseStatus.NEEDS_REVIEW, CaseStatus.FAILED}


def _matched(a: AlertIn) -> set:
    return set(a.raw.get("matched_events", [])) if isinstance(a.raw, dict) else set()


def _grew(old: AlertIn, new: AlertIn) -> bool:
    """Did the source report more about the same attack (new events, another rule, higher severity)?"""
    if new.source == "wazuh" and len(_matched(new)) <= len(_matched(old)):
        same = True  # cases opened before Day 28 used other event IDs: more events, not other IDs, means growth
    else:
        same = _matched(new) <= _matched(old)
    return not same or new.rule_name != old.rule_name or new.severity != old.severity


def _too_soon(case: Case, alert: AlertIn) -> bool:
    """Only more events of the same kind, and the report is fresh: wait (the next check retries)."""
    if alert.rule_name != case.alert.rule_name or alert.severity != case.alert.severity:
        return False
    # A long attack would otherwise use one LLM call every 30 seconds: after the second report,
    # wait until it has grown by half.
    if case.report_version >= 2 and len(_matched(alert)) < 1.5 * len(_matched(case.alert)):
        return True
    last = case.report_created_at or case.updated_at
    return (datetime.now(UTC) - last).total_seconds() < settings.monitor_reanalyse_seconds


def open_new_cases(session: Session, alerts: list[AlertIn], log_source: str,
                   then: Callable[[Case], Case] | None = None) -> tuple[list[str], list[str]]:
    """Create a case for each alert that has none yet. Returns (new or updated case IDs, alert IDs unchanged).

    Day 18: an attack seen while still in progress grows (e.g. a successful login after the
    guessing). If its case is still undecided, the case is updated and analysed again; if it was
    already decided, the new activity opens a follow-up case.
    """
    latest = {}
    for c in sorted(repo.list_cases(session), key=lambda c: c.created_at):
        if c.log_source == log_source:
            latest[c.alert.alert_id.split("+")[0]] = c
    new, skipped = [], []
    for alert in alerts:
        existing = latest.get(alert.alert_id)
        if existing is not None and not _grew(existing.alert, alert):
            skipped.append(alert.alert_id)
            continue
        if existing is not None and existing.status == CaseStatus.ANALYSING:
            skipped.append(alert.alert_id)  # picked up on the next check, once this analysis ends
            continue
        if existing is not None and existing.status in UNDECIDED:
            if _too_soon(existing, alert):
                skipped.append(alert.alert_id)
                continue
            case = refresh_alert(session, existing, alert.model_copy(update={"alert_id": existing.alert.alert_id}))
        else:
            if existing is not None:  # decided already: the new activity is a follow-up case
                alert = alert.model_copy(update={"alert_id": f"{alert.alert_id}+{len(_matched(alert))}"})
            case = intake_alert(session, alert, log_source)
        if then:
            case = then(case)
        new.append(case.case_id)
        latest[alert.alert_id.split("+")[0]] = case
    return new, skipped
