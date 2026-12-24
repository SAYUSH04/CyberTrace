"""Routes for alerts and cases."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..auth.reviewer import require_reviewer
from ..config import settings
from ..db import repository as repo
from ..ingestion.normalise import NormalisationError
from ..orchestrator.intake import intake_alert
from ..orchestrator.pipeline import DecisionRefused, analyse_case, decide_case, rollback_case
from ..origin import WEBHOOK_SOURCE, origin_of
from ..scenarios import list_scenarios, load_scenario
from ..schemas import AlertIn, Case, CaseStatus, DecisionIn, NormalisedEvent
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
    response: str | None = None  # Day 20: the proposed action, e.g. "block_ip 203.0.113.10"
    origin: str = "practice"  # Day 28: real (a real computer), lab, or practice (a scenario)
    outcome: str | None = None  # Day 20: e.g. "approved, effective", "rejected", "undone"

    @classmethod
    def of(cls, case: Case) -> "CaseSummary":
        severity = case.agent_result.severity if case.agent_result else case.alert.severity
        return cls(
            case_id=case.case_id, status=case.status, rule_name=case.alert.rule_name,
            severity=severity.value, user=case.alert.user, host=case.alert.host,
            source_ip=case.alert.source_ip, related_events=len(case.related_event_ids),
            created_at=case.created_at.isoformat(), origin=origin_of(case),
            response=_response(case), outcome=_outcome(case),
        )


def _response(case: Case) -> str | None:
    if not case.agent_result:
        return None
    a = case.agent_result.proposed_action
    return f"{a.action_type.value} {a.target}" if a.target else a.action_type.value


def _outcome(case: Case) -> str | None:
    if case.rollback and case.rollback.result.status.value == "succeeded":
        return "action undone"
    if case.decision is None:
        return None
    words = {"approve": "approved", "reject": "rejected", "escalate": "escalated",
             "request_more_evidence": "more evidence asked"}
    text = words[case.decision.decision.value]
    if case.action_result and case.action_result.status.value == "failed":
        return text + ", action failed"
    if case.post_action_check and case.post_action_check.outcome.value != "not_applicable":
        return f"{text}, {case.post_action_check.outcome.value.replace('_', ' ')}"
    return text


def _known_scenario(name: str) -> str:
    if name not in list_scenarios():
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Unknown scenario {name!r}. Known: {list_scenarios()}")
    return name


def _practice(name: str) -> str:
    if settings.data_mode != "demo":
        raise HTTPException(status.HTTP_409_CONFLICT, "practice scenarios are off (DATA_MODE=live); "
                                                      "set DATA_MODE=demo in .env to use them")
    return _known_scenario(name)


def _case_or_404(session: Session, case_id: str) -> Case:
    try:
        return repo.get_case(session, case_id)
    except repo.CaseNotFound:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No case {case_id!r}") from None


def _intake_and_analyse(request: Request, session: Session, alert: AlertIn, source: str, analyse: bool,
                        wait: bool = True) -> Case:
    try:
        case = intake_alert(session, alert, source)
    except NormalisationError as exc:
        raise HTTPException(422, str(exc)) from None
    if analyse and not wait:  # Day 18: answer at once; the case updates live as the agent works
        request.app.state.worker.submit(case.case_id)
        return case
    return analyse_case(session, case, request.app.state.llm_for_case) if analyse else case


@router.post("/alerts", response_model=Case, status_code=status.HTTP_201_CREATED)
def submit_alert(
    alert: AlertIn,
    request: Request,
    scenario: str | None = Query(default=None, description="Practice only: the scenario whose logs to search"),
    analyse: bool = Query(default=True, description="Run the agent right away (false = stop at RECEIVED)"),
    wait: bool = Query(default=True, description="false = return at once and analyse in the background (for SIEM webhooks)"),
    session: Session = Depends(get_session),
) -> Case:
    """Submit an alert: create a case, fetch related logs, and (by default) run the agent up to NEEDS_REVIEW.

    Without ?scenario= the alert is real: its evidence is searched in the events saved from this computer and
    Wazuh (Day 28; before that, a real alert was wrongly checked against scenario A's made-up logs)."""
    if scenario is None and settings.data_mode == "demo":
        scenario = settings.default_scenario
    source = _practice(scenario) if scenario else WEBHOOK_SOURCE
    return _intake_and_analyse(request, session, alert, source, analyse, wait)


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
    """Empty in live mode, where practice scenarios are off."""
    return list_scenarios() if settings.data_mode == "demo" else []


@router.post("/scenarios/{name}/submit", response_model=Case, status_code=status.HTTP_201_CREATED,
             tags=["scenarios"])
def submit_scenario(name: str, request: Request, analyse: bool = True, wait: bool = True,
                    session: Session = Depends(get_session)) -> Case:
    """Demo shortcut: submit the scenario's own alert.json."""
    alert = load_scenario(_practice(name)).alert
    return _intake_and_analyse(request, session, alert, name, analyse, wait)


@router.post("/cases/{case_id}/analyse", response_model=Case)
def analyse(case_id: str, request: Request, session: Session = Depends(get_session)) -> Case:
    """Run (or re-run after FAILED) the agent on a case."""
    case = _case_or_404(session, case_id)
    if case.status not in (CaseStatus.RECEIVED, CaseStatus.FAILED):
        raise HTTPException(status.HTTP_409_CONFLICT, f"case is {case.status.value}; only RECEIVED or FAILED cases can be analysed")
    return analyse_case(session, case, request.app.state.llm_for_case)


@router.post("/cases/{case_id}/decision", response_model=Case)
def decide(case_id: str, decision: DecisionIn, request: Request, reviewer: str = Depends(require_reviewer),
           session: Session = Depends(get_session)) -> Case:
    """Approve, reject, escalate, or ask for more evidence. Needs the reviewer login (HTTP Basic).

    The body must name the exact action_type and target that were proposed.
    Approving runs policy check, simulated action and post-action check.
    request_more_evidence re-runs the agent with the reason as the reviewer's question.
    escalate hands the case to an analyst. Neither runs an action.
    """
    if decision.reviewer != reviewer:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "reviewer in the body must be the logged-in reviewer")
    case = _case_or_404(session, case_id)
    try:
        return decide_case(session, case, decision, reviewer, request.app.state.llm_for_case)
    except DecisionRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None


class RollbackIn(BaseModel):
    reviewer: str
    reason: str


@router.post("/cases/{case_id}/rollback", response_model=Case)
def rollback(case_id: str, body: RollbackIn, reviewer: str = Depends(require_reviewer),
             session: Session = Depends(get_session)) -> Case:
    """Day 19: undo the approved action (block, lock, isolation, quarantine). Needs the reviewer login."""
    if body.reviewer != reviewer:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "reviewer in the body must be the logged-in reviewer")
    if not body.reason.strip():
        raise HTTPException(422, "say why the action is being undone")
    try:
        return rollback_case(session, _case_or_404(session, case_id), reviewer, body.reason.strip())
    except DecisionRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
