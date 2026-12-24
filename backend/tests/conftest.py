import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import json

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.llm import FakeLLM  # noqa: E402
from app.main import create_app

settings.data_mode = "demo"  # most tests use the practice scenarios; test_real_data.py covers live mode
settings.host_monitor = "off"


@pytest.fixture(autouse=True)
def fresh_readers():
    """Each test has its own database, so the log readers must start from the beginning."""
    from app.host import collect
    collect.reset()


def canned_llm(case):
    """Always the scenario's canned answer, so tests never call Gemini even if .env says so."""
    text = (settings.scenarios_dir / case.log_source / "fake_agent_output.json").read_text(encoding="utf-8")
    return FakeLLM(lambda system, prompt: text)


@pytest.fixture
def make_client(tmp_path):
    """Build an API client on a fresh SQLite file, optionally with a custom LLM."""
    clients = []

    def _make(llm_for_case=canned_llm):
        c = TestClient(create_app(f"sqlite:///{tmp_path / f'test{len(clients)}.db'}", llm_for_case))
        clients.append(c)
        return c

    yield _make
    for c in clients:
        c.close()


@pytest.fixture
def client(make_client):
    return make_client()


REVIEWER = (settings.reviewer_username, settings.reviewer_password)


@pytest.fixture
def scenario_a_alert() -> dict:
    path = settings.scenarios_dir / "a_suspicious_login" / "alert.json"
    return json.loads(path.read_text(encoding="utf-8"))
