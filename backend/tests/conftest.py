import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import json

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import create_app


@pytest.fixture
def client(tmp_path):
    """An API client backed by a fresh SQLite file for each test."""
    app = create_app(f"sqlite:///{tmp_path / 'test.db'}")
    with TestClient(app) as c:
        yield c


@pytest.fixture
def scenario_a_alert() -> dict:
    path = settings.scenarios_dir / "a_suspicious_login" / "alert.json"
    return json.loads(path.read_text(encoding="utf-8"))
