"""Day 14: routes for the Docker attack lab (see docs/LAB.md)."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..auth.reviewer import require_reviewer
from ..lab import LAB_SOURCE
from ..lab.actions import lab_state, reset_lab
from ..lab.authlog import lab_events
from ..lab.detect import detect_all
from ..lab.docker import LabUnavailable
from ..orchestrator.pipeline import analyse_case
from ..realtime.sources import open_new_cases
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


def _then(request: Request, session: Session, analyse: bool, wait: bool):
    """What to do with each new case: analyse now, queue it for the background worker, or nothing."""
    if not analyse:
        return None
    if wait:
        return lambda case: analyse_case(session, case, request.app.state.llm_for_case)

    def queue(case):
        request.app.state.worker.submit(case.case_id)
        return case
    return queue


@router.get("/status")
def status_() -> dict:
    """Is the lab running, and what has CyberTrace changed on the lab server?"""
    try:
        events = lab_events()
        return {"running": True, "log_events": len(events), **lab_state()}
    except LabUnavailable as exc:
        return {"running": False, "error": str(exc)}


@router.post("/detect", response_model=DetectResult)
def detect(request: Request, analyse: bool = Query(default=True),
           wait: bool = Query(default=True, description="false: analyse in the background and return at once"),
           session: Session = Depends(get_session)):
    """Read the lab server's auth.log, run the detection rule, and open a case for each new alert."""
    events = _lab_call(lab_events)
    alerts = detect_all(events)
    new, skipped = open_new_cases(session, alerts, LAB_SOURCE, _then(request, session, analyse, wait))
    return DetectResult(log_events=len(events), alerts_found=len(alerts), new_case_ids=new, already_open=skipped)


@router.post("/reset")
def reset(_: str = Depends(require_reviewer)) -> dict:
    """Undo CyberTrace's firewall rules and account locks and clear auth.log (reviewer login needed)."""
    return {"done": _lab_call(reset_lab)}
