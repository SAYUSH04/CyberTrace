"""Where live alerts come from, and how a new alert becomes a case (shared by buttons and the monitor)."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from ..config import settings
from ..db import repository as repo
from ..integrations.wazuh import WAZUH_SOURCE, alerts_for_cases, wazuh_events
from ..lab import LAB_SOURCE
from ..lab.authlog import lab_events
from ..lab.detect import detect_all
from ..orchestrator.intake import intake_alert, refresh_alert
from ..schemas import AlertIn, Case, CaseStatus


@dataclass
class Source:
    name: str  # also the case's log_source
    read: Callable[[], tuple[int, list[AlertIn]]]  # -> (events read, alerts)


def read_lab() -> tuple[int, list[AlertIn]]:
    events = lab_events()
    return len(events), detect_all(events)


def read_wazuh() -> tuple[int, list[AlertIn]]:
    events = wazuh_events()
    return len(events), alerts_for_cases(events)


SOURCES = [Source(LAB_SOURCE, read_lab), Source(WAZUH_SOURCE, read_wazuh)]


UNDECIDED = {CaseStatus.RECEIVED, CaseStatus.NEEDS_REVIEW, CaseStatus.FAILED}


def _matched(a: AlertIn) -> set:
    return set(a.raw.get("matched_events", [])) if isinstance(a.raw, dict) else set()


def _grew(old: AlertIn, new: AlertIn) -> bool:
    """Did the source report more about the same attack (new events, another rule, higher severity)?"""
    return (not _matched(new) <= _matched(old)) or new.rule_name != old.rule_name or new.severity != old.severity


def _too_soon(case: Case, alert: AlertIn) -> bool:
    """Only more events of the same kind, and the report is fresh: wait (the next check retries)."""
    if alert.rule_name != case.alert.rule_name or alert.severity != case.alert.severity:
        return False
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
