"""Stages 1-3 of the workflow: alert intake, normalisation, case creation,
and fetching related logs. The agent stage (Day 3-4) continues from here."""

from sqlalchemy.orm import Session

from ..db import repository as repo
from ..ingestion.normalise import normalise_alert
from ..schemas import AlertIn, Case
from ..tools.log_search import SearchQuery, SearchStatus, search_scenario_logs


def intake_alert(session: Session, alert: AlertIn, log_source: str) -> Case:
    alert = normalise_alert(alert)  # raises NormalisationError on bad input
    case = repo.create_case(session, alert, log_source)

    result = search_scenario_logs(log_source, SearchQuery.for_alert(alert))
    audit_data = {
        "status": result.status.value,
        "source": result.source,
        "event_ids": [e.event_id for e in result.events],
        "query": result.query.model_dump(mode="json"),
        "retrieved_at": result.retrieved_at.isoformat(),
        "unavailable_sources": result.unavailable_sources,
    }
    if result.status == SearchStatus.ERROR:
        repo.add_audit(session, case.case_id, "log_search", f"Log search FAILED: {result.error}",
                       data={**audit_data, "error": result.error})
        session.commit()
        return case

    repo.store_case_events(session, case.case_id, result.events)
    message = f"Log search found {len(result.events)} related events"
    if result.unavailable_sources:
        message += "; UNAVAILABLE: " + ", ".join(f"{k} ({v})" for k, v in result.unavailable_sources.items())
    repo.add_audit(session, case.case_id, "log_search", message, data=audit_data)
    case = case.model_copy(update={"related_event_ids": [e.event_id for e in result.events],
                                   "unavailable_sources": result.unavailable_sources})
    return repo.update_case(session, case)
