"""All reads and writes of cases, their events and the audit log.

Routes and the pipeline call these functions instead of touching tables,
so the status rules are enforced in one place.
"""

import logging
import secrets
from datetime import UTC, datetime

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..origin import origin_of
from ..realtime import bus
from ..schemas import AlertIn, Case, CaseStatus, NormalisedEvent, can_transition
from .models import AuditRow, CaseEventRow, CaseRow

log = logging.getLogger(__name__)


class CaseNotFound(Exception):
    pass


class InvalidTransition(Exception):
    pass


def now_utc() -> datetime:
    return datetime.now(UTC)


def new_case_id(at: datetime) -> str:
    return f"CASE-{at:%Y%m%d}-{secrets.token_hex(3).upper()}"


def _save(session: Session, case: Case) -> None:
    row = session.get(CaseRow, case.case_id) or CaseRow(case_id=case.case_id)
    row.status = case.status.value
    row.created_at = case.created_at.isoformat()
    row.updated_at = case.updated_at.isoformat()
    row.data = case.model_dump(mode="json")
    session.add(row)


def create_case(session: Session, alert: AlertIn, log_source: str) -> Case:
    at = now_utc()
    case = Case(
        case_id=new_case_id(at), status=CaseStatus.RECEIVED, alert=alert,
        log_source=log_source, created_at=at, updated_at=at,
    )
    case = case.model_copy(update={"origin": origin_of(case)})
    _save(session, case)
    add_audit(session, case.case_id, "intake", "Alert received and case created",
              data={"alert_id": alert.alert_id, "rule_name": alert.rule_name})
    session.commit()
    bus.publish("case", case_id=case.case_id, status=case.status.value)
    return case


def _upgrade(data: dict) -> dict:
    """Fill in fields added after a case was saved, so an older cybertrace.db still loads."""
    decision = data.get("decision")
    if isinstance(decision, dict) and "report_version" not in decision:
        # Before Day 11 a decision did not name its report; there was only one, version 1.
        data = {**data, "decision": {**decision, "report_version": max(1, data.get("report_version") or 1)}}
    return data


def _load(data: dict) -> Case:
    case = Case.model_validate(_upgrade(data))
    return case.model_copy(update={"origin": origin_of(case)})


def get_case(session: Session, case_id: str) -> Case:
    row = session.get(CaseRow, case_id)
    if row is None:
        raise CaseNotFound(case_id)
    return _load(row.data)


def list_cases(session: Session, status: CaseStatus | None = None) -> list[Case]:
    query = select(CaseRow).order_by(CaseRow.created_at.desc())
    if status is not None:
        query = query.where(CaseRow.status == status.value)
    cases = []
    for row in session.scalars(query):
        try:
            cases.append(_load(row.data))
        except ValidationError as exc:  # one unreadable old row must not break the list, the monitor or the lab
            log.warning("skipping case %s: saved by an older version and cannot be read (%s errors)",
                        row.case_id, exc.error_count())
    return cases


def update_case(session: Session, case: Case, new_status: CaseStatus | None = None,
                actor: str = "system", message: str | None = None) -> Case:
    """Save changes to a case. A status change must be allowed by ALLOWED_TRANSITIONS."""
    updates: dict = {"updated_at": now_utc()}
    if new_status is not None and new_status != case.status:
        if not can_transition(case.status, new_status):
            raise InvalidTransition(f"{case.status.value} -> {new_status.value} is not allowed")
        updates["status"] = new_status
        add_audit(session, case.case_id, "status", message or f"{case.status.value} -> {new_status.value}",
                  actor=actor, data={"from": case.status.value, "to": new_status.value})
    updated = case.model_copy(update=updates)
    _save(session, updated)
    session.commit()
    bus.publish("case", case_id=updated.case_id, status=updated.status.value)  # Day 18: live dashboard
    return updated


def fail_interrupted(session: Session) -> None:
    """Day 28: a case that was being analysed when the backend stopped would stay ANALYSING for ever."""
    for case in list_cases(session, CaseStatus.ANALYSING):
        update_case(session, case.model_copy(update={"error": "the backend was stopped during the analysis"}),
                    CaseStatus.FAILED, message="The backend was stopped during the analysis; run the agent again")


def store_case_events(session: Session, case_id: str, events: list[NormalisedEvent]) -> None:
    for event in events:
        session.add(CaseEventRow(case_id=case_id, event_id=event.event_id, data=event.model_dump(mode="json")))
    session.commit()


def get_case_events(session: Session, case_id: str) -> list[NormalisedEvent]:
    rows = session.scalars(select(CaseEventRow).where(CaseEventRow.case_id == case_id).order_by(CaseEventRow.id))
    events = [NormalisedEvent.model_validate(r.data) for r in rows]
    return sorted(events, key=lambda e: e.timestamp)


def add_audit(session: Session, case_id: str, stage: str, message: str,
              actor: str = "system", data: dict | None = None) -> None:
    """Add an audit entry. The caller commits."""
    session.add(AuditRow(case_id=case_id, timestamp=now_utc().isoformat(), stage=stage,
                         actor=actor, message=message, data=data or {}))


def get_audit(session: Session, case_id: str) -> list[dict]:
    rows = session.scalars(select(AuditRow).where(AuditRow.case_id == case_id).order_by(AuditRow.id))
    return [
        {"timestamp": r.timestamp, "stage": r.stage, "actor": r.actor, "message": r.message, "data": r.data}
        for r in rows
    ]
