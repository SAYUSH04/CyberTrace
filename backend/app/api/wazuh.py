"""Day 17: routes for the Wazuh SIEM connection (see docs/WAZUH.md)."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..config import settings
from ..integrations.wazuh import WAZUH_SOURCE, alerts_for_cases, wazuh_events
from ..lab.docker import LabUnavailable
from ..realtime.sources import open_new_cases
from .deps import get_session
from .lab import _then

router = APIRouter(prefix="/api/wazuh", tags=["wazuh"])


class SyncResult(BaseModel):
    wazuh_alerts: int
    case_alerts: int
    new_case_ids: list[str]
    already_open: list[str]


def _events():
    try:
        return wazuh_events()
    except (LabUnavailable, RuntimeError, OSError) as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, f"Wazuh not available: {exc}") from None


@router.get("/status")
def wazuh_status() -> dict:
    try:
        events = wazuh_events()
    except (LabUnavailable, RuntimeError, OSError) as exc:
        return {"running": False, "error": str(exc)}
    strong = [e for e in events if int(e.raw["level"]) >= settings.wazuh_min_level]
    return {"running": True, "alerts": len(events), "high_level_alerts": len(strong), "min_level": settings.wazuh_min_level}


@router.post("/sync", response_model=SyncResult)
def sync(request: Request, analyse: bool = Query(default=True), wait: bool = Query(default=True),
         session: Session = Depends(get_session)):
    """Read Wazuh's alerts and open a case for each new high-level one (grouped per attacking IP)."""
    events = _events()
    alerts = alerts_for_cases(events)
    new, skipped = open_new_cases(session, alerts, WAZUH_SOURCE, _then(request, session, analyse, wait))
    return SyncResult(wazuh_alerts=len(events), case_alerts=len(alerts), new_case_ids=new, already_open=skipped)
