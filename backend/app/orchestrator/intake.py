"""Stages 1-3 of the workflow: alert intake, normalisation, case creation,
and fetching related logs. The agent stage (Day 3-4) continues from here."""

from sqlalchemy.orm import Session

from ..config import settings
from ..db import repository as repo
from ..evidence.history import build_history
from ..evidence.select import select_events
from ..ingestion.normalise import normalise_alert
from ..schemas import AlertIn, Case
from ..tools.log_search import SearchQuery, SearchStatus, search_logs


def intake_alert(session: Session, alert: AlertIn, log_source: str) -> Case:
    alert = normalise_alert(alert)  # raises NormalisationError on bad input
    case = repo.create_case(session, alert, log_source)

    result = search_logs(log_source, SearchQuery.for_alert(alert), session)
    found = len(result.events)
    result.events, scope = select_events(alert, result.events, settings.max_events_per_case)
    audit_data = {
        "status": result.status.value,
        "source": result.source,
        "event_ids": [e.event_id for e in result.events],
        "query": result.query.model_dump(mode="json"),
        "retrieved_at": result.retrieved_at.isoformat(),
        "unavailable_sources": result.unavailable_sources,
        "evidence_scope": scope,
    }
    if result.status == SearchStatus.ERROR:
        repo.add_audit(session, case.case_id, "log_search", f"Log search FAILED: {result.error}",
                       data={**audit_data, "error": result.error})
        session.commit()
        return case

    repo.store_case_events(session, case.case_id, result.events)
    message = f"Log search found {found} related events"
    if scope:
        message += f"; the {len(result.events)} most relevant are given to the agent"
    if result.unavailable_sources:
        message += "; UNAVAILABLE: " + ", ".join(f"{k} ({v})" for k, v in result.unavailable_sources.items())
    repo.add_audit(session, case.case_id, "log_search", message, data=audit_data)
    case = case.model_copy(update={"related_event_ids": [e.event_id for e in result.events],
                                   "unavailable_sources": result.unavailable_sources, "evidence_scope": scope,
                                   "history": build_history(session, case)})
    return repo.update_case(session, case)


def refresh_alert(session: Session, case: Case, alert: AlertIn) -> Case:
    """Day 18: the same attack grew (more events, a success, a stronger rule) while the case is open.

    The case gets the new alert, the log search runs again (new events are added), and
    the current report, if any, moves to report_history: the case must be analysed again,
    and a reviewer can no longer approve the old report (its version is out of date).
    """
    from ..schemas import ReportVersion

    alert = normalise_alert(alert)
    result = search_logs(case.log_source, SearchQuery.for_alert(alert), session)
    result.events, scope = select_events(alert, result.events, settings.max_events_per_case)
    have = set(case.related_event_ids)
    new_events = [e for e in result.events if e.event_id not in have]
    repo.store_case_events(session, case.case_id, new_events)
    repo.add_audit(session, case.case_id, "alert_update",
                   f"The alert was updated by its source ({alert.rule_name}); {len(new_events)} new related events",
                   data={"rule_name": alert.rule_name, "severity": alert.severity.value,
                         "new_event_ids": [e.event_id for e in new_events]})
    update = {"alert": alert, "evidence_scope": scope, "unavailable_sources": result.unavailable_sources, "related_event_ids": [*case.related_event_ids, *(e.event_id for e in new_events)]}
    if case.agent_result is not None:
        old = ReportVersion(version=case.report_version, agent_result=case.agent_result, agent_model=case.agent_model,
                            evidence_check=case.evidence_check, policy_precheck=case.policy_precheck,
                            created_at=case.report_created_at or case.updated_at,
                            replaced_because="the alert was updated with new activity before a decision")
        update |= {"agent_result": None, "evidence_check": None, "agent_trace": None, "policy_precheck": None,
                   "report_history": [*case.report_history, old]}
    case = case.model_copy(update=update)
    status = None  # keep the status: analyse_case starts from RECEIVED, FAILED or NEEDS_REVIEW
    return repo.update_case(session, case, status, message="New activity: the case will be analysed again")
