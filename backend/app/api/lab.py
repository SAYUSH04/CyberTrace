"""Day 14: routes for the Docker attack lab (see docs/LAB.md)."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..auth.reviewer import require_reviewer
from ..db import repository as repo
from ..lab import LAB_SOURCE
from ..lab.actions import lab_state, reset_lab
from ..lab.authlog import lab_events
from ..lab.detect import detect_brute_force
from ..lab.docker import LabUnavailable
from ..orchestrator.intake import intake_alert
from ..orchestrator.pipeline import analyse_case
from .deps import get_session

router = APIRouter(prefix="/api/lab", tags=["lab"])


class DetectResult(BaseModel):
    log_events: int
    alerts_found: int
    new_case_ids: list[str]
    already_open: list[str]  # alert IDs that already have a case


def _lab_call(fn):
    try:
        return fn()
    except LabUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None


@router.get("/status")
def status_() -> dict:
    """Is the lab running, and what has CyberTrace changed on the lab server?"""
    try:
        events = lab_events()
        return {"running": True, "log_events": len(events), **lab_state()}
    except LabUnavailable as exc:
        return {"running": False, "error": str(exc)}


@router.post("/detect", response_model=DetectResult)
def detect(request: Request, analyse: bool = Query(default=True), session: Session = Depends(get_session)):
    """Read the lab server's auth.log, run the detection rule, and open a case for each new alert."""
    events = _lab_call(lab_events)
    alerts = detect_brute_force(events)
    known = {c.alert.alert_id for c in repo.list_cases(session) if c.log_source == LAB_SOURCE}
    new, skipped = [], []
    for alert in alerts:
        if alert.alert_id in known:
            skipped.append(alert.alert_id)
            continue
        case = intake_alert(session, alert, LAB_SOURCE)
        if analyse:
            case = analyse_case(session, case, request.app.state.llm_for_case)
        new.append(case.case_id)
    return DetectResult(log_events=len(events), alerts_found=len(alerts), new_case_ids=new, already_open=skipped)


@router.post("/reset")
def reset(_: str = Depends(require_reviewer)) -> dict:
    """Undo CyberTrace's firewall rules and account locks and clear auth.log (reviewer login needed)."""
    return {"done": _lab_call(reset_lab)}
