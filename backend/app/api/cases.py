"""Routes for alerts and cases."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..config import settings
from ..db import repository as repo
from ..ingestion.normalise import NormalisationError
from ..orchestrator.intake import intake_alert
from ..scenarios import list_scenarios, load_scenario
from ..schemas import AlertIn, Case, CaseStatus, NormalisedEvent
from .deps import get_session

router = APIRouter(prefix="/api", tags=["cases"])


class CaseSummary(BaseModel):
    """One row in the case list."""

    case_id: str
    status: CaseStatus
    rule_name: str
    severity: str
    user: str | None
    host: str | None
    source_ip: str | None
    related_events: int
    created_at: str

    @classmethod
    def of(cls, case: Case) -> "CaseSummary":
        severity = case.agent_result.severity if case.agent_result else case.alert.severity
        return cls(
            case_id=case.case_id, status=case.status, rule_name=case.alert.rule_name,
            severity=severity.value, user=case.alert.user, host=case.alert.host,
            source_ip=case.alert.source_ip, related_events=len(case.related_event_ids),
            created_at=case.created_at.isoformat(),
        )


def _known_scenario(name: str) -> str:
    if name not in list_scenarios():
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Unknown scenario {name!r}. Known: {list_scenarios()}")
    return name


def _case_or_404(session: Session, case_id: str) -> Case:
    try:
        return repo.get_case(session, case_id)
    except repo.CaseNotFound:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No case {case_id!r}") from None


@router.post("/alerts", response_model=Case, status_code=status.HTTP_201_CREATED)
def submit_alert(
    alert: AlertIn,
    scenario: str = Query(default=settings.default_scenario, description="Scenario whose logs to search (MVP)"),
    session: Session = Depends(get_session),
) -> Case:
    """Submit an alert. Creates a case and fetches related logs."""
    try:
        return intake_alert(session, alert, _known_scenario(scenario))
    except NormalisationError as exc:
        raise HTTPException(422, str(exc)) from None


@router.get("/cases", response_model=list[CaseSummary])
def get_cases(status_filter: CaseStatus | None = Query(default=None, alias="status"),
              session: Session = Depends(get_session)) -> list[CaseSummary]:
    return [CaseSummary.of(c) for c in repo.list_cases(session, status_filter)]


@router.get("/cases/{case_id}", response_model=Case)
def get_case(case_id: str, session: Session = Depends(get_session)) -> Case:
    return _case_or_404(session, case_id)


@router.get("/cases/{case_id}/events", response_model=list[NormalisedEvent])
def get_case_events(case_id: str, session: Session = Depends(get_session)) -> list[NormalisedEvent]:
    """The related log events found for this case, oldest first."""
    _case_or_404(session, case_id)
    return repo.get_case_events(session, case_id)


@router.get("/cases/{case_id}/audit")
def get_case_audit(case_id: str, session: Session = Depends(get_session)) -> list[dict]:
    """Every step recorded for this case, oldest first."""
    _case_or_404(session, case_id)
    return repo.get_audit(session, case_id)


@router.get("/scenarios", response_model=list[str], tags=["scenarios"])
def get_scenarios() -> list[str]:
    return list_scenarios()


@router.post("/scenarios/{name}/submit", response_model=Case, status_code=status.HTTP_201_CREATED,
             tags=["scenarios"])
def submit_scenario(name: str, session: Session = Depends(get_session)) -> Case:
    """Demo shortcut: submit the scenario's own alert.json."""
    alert = load_scenario(_known_scenario(name)).alert
    return intake_alert(session, alert, name)
