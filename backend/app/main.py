"""FastAPI app. Run from the backend folder:

    uvicorn app.main:app --reload

then open http://127.0.0.1:8000/docs
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api import cases, lab, live, metrics, wazuh
from .config import settings
from .db import live_events
from .db import repository as repo
from .db.session import Database
from .host import collect as host
from .orchestrator.llm_provider import default_llm_for_case
from .realtime.monitor import Monitor
from .realtime.worker import AnalysisWorker


def create_app(database_url: str | None = None, llm_for_case=None, monitor: bool | None = None) -> FastAPI:
    """monitor: start the live monitor with the app (default: MONITOR_ENABLED from .env)."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # this database may not have what an earlier app instance read
        host.reset()
        for session in app.state.db.session():
            live_events.purge_old(session)
            repo.fail_interrupted(session)
        if settings.monitor_enabled if monitor is None else monitor:
            app.state.monitor.start()
        yield
        if app.state.monitor.running:
            app.state.monitor.stop()
        app.state.worker.shutdown()

    app = FastAPI(
        title="CyberTrace API",
        version="0.5.0",
        description="Alert intake, AI investigation, human approval and controlled response, live.",
        lifespan=lifespan,
    )
    app.state.db = Database(database_url or settings.database_url)
    app.state.llm_for_case = llm_for_case or default_llm_for_case  # tests pass their own
    app.state.worker = AnalysisWorker(app.state.db, app.state.llm_for_case)  # Day 18: background analysis
    app.state.monitor = Monitor(app.state.db, app.state.worker)  # Day 18: live monitoring
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],  # Vite dev server (Day 5)
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(cases.router)
    app.include_router(lab.router)
    app.include_router(wazuh.router)
    app.include_router(live.router)
    app.include_router(metrics.router)

    @app.get("/api/health", tags=["health"])
    def health() -> dict:
        return {"status": "ok", "llm_provider": settings.llm_provider, "agent_mode": settings.agent_mode, "data_mode": settings.data_mode, "monitor": app.state.monitor.running}

    return app


app = create_app()
