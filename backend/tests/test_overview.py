"""Day 26: the overview counts and the health page."""

from app.config import settings
from app.scenario_runner import run_scenario


def test_overview_counts_cases(client):
    run_scenario(client, "a_suspicious_login")   # approved and closed
    client.post("/api/scenarios/l_ransomware/submit")  # waiting for review
    d = client.get("/api/overview").json()
    assert d["cases"] == 2 and d["needs_review"] == 1 and d["open"] == 1 and d["contained"] == 1
    assert sum(d["by_severity"].values()) == 2 and d["by_source"] == {"Scenarios": 2}
    assert len(d["last_24h"]) == 24 and sum(h["cases"] for h in d["last_24h"]) == 2
    assert ["203.0.113.10", 1] in d["top_ips"]
    assert d["top_techniques"] and {"id", "name", "cases"} <= set(d["top_techniques"][0])


def test_health_without_probe_never_calls_services(client, monkeypatch):
    from app.tools import threat_intel

    def boom(*a):
        raise AssertionError("no lookups without probe")
    monkeypatch.setattr(threat_intel, "_abuseipdb", boom)
    monkeypatch.setattr(settings, "abuseipdb_api_key", "k")
    monkeypatch.setattr(settings, "lab_docker", "no-such-docker-binary")
    d = client.get("/api/readiness").json()
    states = {c["name"]: c["state"] for c in d["checks"]}
    assert states["AbuseIPDB"] == "OK" and states["Docker lab"] == "MISSING" and d["probed"] is False
    assert d["ok"] + d["missing"] + d["failed"] == len(d["checks"])
