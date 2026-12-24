"""Day 18: live updates (Server-Sent Events) and the monitor's controls."""

import asyncio
import json

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from ..auth.reviewer import require_reviewer
from ..db import live_events
from ..realtime import bus
from .deps import get_session

router = APIRouter(prefix="/api", tags=["live"])
HEARTBEAT_SECONDS = 15


@router.get("/stream")
async def stream(request: Request) -> StreamingResponse:
    """Server-Sent Events: one `data: {...}` line per case change, new case or monitor change.

    The dashboard opens this once (EventSource) and refreshes what changed. A comment line
    every 15 s keeps proxies from closing an idle connection.
    """
    queue = bus.subscribe()

    async def events():
        try:
            yield f"data: {json.dumps({'type': 'hello'})}\n\n"
            while not await request.is_disconnected():
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=HEARTBEAT_SECONDS)
                except TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                yield f"data: {json.dumps(event)}\n\n"
        finally:
            bus.unsubscribe(queue)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/events/recent")
def recent_events(limit: int = Query(default=30, ge=1, le=200), session: Session = Depends(get_session)) -> dict:
    """Day 28: the newest real events, as they arrive from this computer and Wazuh."""
    return {"events": live_events.recent(session, limit), "sources": live_events.stats(session)}


@router.get("/monitor")
def monitor_status(request: Request) -> dict:
    m, w = request.app.state.monitor, request.app.state.worker
    return {**m.status, "running": m.running, "interval_seconds": m.interval, "analysis_queue": len(w.queued),
            "dashboards_connected": bus.subscriber_count()}


@router.post("/monitor/start")
def monitor_start(request: Request, _: str = Depends(require_reviewer)) -> dict:
    request.app.state.monitor.start()
    return monitor_status(request)


@router.post("/monitor/stop")
def monitor_stop(request: Request, _: str = Depends(require_reviewer)) -> dict:
    request.app.state.monitor.stop()
    return monitor_status(request)


@router.post("/monitor/check-now")
def monitor_check_now(request: Request) -> dict:
    """Run one monitoring round now (the same as one tick of the monitor), even if it is stopped."""
    opened = request.app.state.monitor.run_once()
    return {"new_case_ids": opened, **monitor_status(request)}
