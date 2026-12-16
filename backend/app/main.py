"""FastAPI app. Run from the backend folder:

    uvicorn app.main:app --reload

then open http://127.0.0.1:8000/docs
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api import cases, lab, wazuh
from .config import settings
from .db.session import Database
from .orchestrator.llm_provider import default_llm_for_case


def create_app(database_url: str | None = None, llm_for_case=None) -> FastAPI:
    app = FastAPI(
        title="CyberTrace API",
        version="0.4.0",
        description="Alert intake, AI investigation, human approval and simulated response (MVP).",
    )
    app.state.db = Database(database_url or settings.database_url)
    app.state.llm_for_case = llm_for_case or default_llm_for_case  # tests pass their own
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],  # Vite dev server (Day 5)
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(cases.router)
    app.include_router(lab.router)
    app.include_router(wazuh.router)

    @app.get("/api/health", tags=["health"])
    def health() -> dict:
        return {"status": "ok", "llm_provider": settings.llm_provider}

    return app


app = create_app()
