"""Day 20: the one-command dashboard filler (scenario part; the lab part needs Docker)."""

import os
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "fill_dashboard.py"


def test_fill_dashboard_gives_every_status_and_severity(tmp_path):
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{tmp_path / 'fill.db'}", "LLM_PROVIDER": "fake"}
    out = subprocess.run([sys.executable, str(SCRIPT), "--reset"], env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stdout + out.stderr
    rows = [line.split() for line in out.stdout.splitlines() if line.startswith("  ") and "CASE-" in line]
    assert {r[0] for r in rows} == {"CLOSED", "ESCALATED", "NEEDS_REVIEW"}
    assert {r[1] for r in rows} == {"info", "low", "medium", "high", "critical"}
    assert "(undone)" in out.stdout
