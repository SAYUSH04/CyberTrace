"""Day 16: ATT&CK mapping rules and the real AbuseIPDB client (HTTP mocked)."""

import io
import urllib.error

import pytest

from app.attack import map_techniques
from app.attack.mapping import RULES, TECHNIQUES
from app.config import settings
from app.scenarios import list_scenarios, load_scenario
from app.tools import threat_intel
from app.tools.threat_intel import lookup_ips

EXPECTED = {
    "a_suspicious_login": {"T1110.001", "T1078", "T1059.001", "T1087.001"},
    "c_incomplete_evidence": {"T1567"},
    "d_contradictory_evidence": {"T1059.001", "T1027"},
    "e_intel_lookup_fails": {"T1204.002", "T1071.001"},
    "f_reviewer_rejects": {"T1133"},
    "g_action_fails": {"T1110.001"},
    "h_prompt_injection": {"T1110.001"},
    "i_cryptominer": {"T1564.001", "T1496", "T1190"},
    "j_malicious_download": {"T1566.002", "T1036.007"},
    "k_phished_password": {"T1078", "T1133", "T1566.002", "T1039"},
    # Day 20
    "l_ransomware": {"T1204.002", "T1486", "T1490"},
    "m_vulnerability_scan": {"T1046"},
    "n_privilege_escalation": {"T1068", "T1136.001", "T1564.001"},
    "o_insider_exfiltration": {"T1567", "T1039"},
    "p_dns_tunnel": {"T1071.004"},
    "q_oncall_admin": {"T1133"},
    "r_sql_injection": {"T1190"},
}


def test_every_scenario_has_an_expectation():
    assert set(EXPECTED) == set(list_scenarios())


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_scenario_techniques(name):
    sc = load_scenario(name)
    found = map_techniques(sc.alert, sc.logs)
    assert {t.technique_id for t in found} == EXPECTED[name]
    ids = {e.event_id for e in sc.logs}
    for t in found:  # every technique points at real events of the case
        assert t.event_ids and set(t.event_ids) <= ids
        assert t.url.startswith("https://attack.mitre.org/techniques/T")


def test_every_rule_has_a_known_technique():
    assert {tid for tid, _ in RULES} <= set(TECHNIQUES)


def test_lab_attacks_map_to_ssh_guessing_and_hidden_miner():
    from pathlib import Path

    from app.lab.authlog import parse_auth_log
    from app.lab.detect import detect_all
    from app.lab.sensor import parse_sensor_log

    data = Path(__file__).parent / "data"
    events = sorted(parse_auth_log((data / "lab_malware_auth.log").read_text())
                    + parse_sensor_log((data / "lab_malware_sensor.log").read_text()), key=lambda e: e.timestamp)
    alert = detect_all(events)[0]
    ids = {t.technique_id for t in map_techniques(alert, events)}
    assert {"T1110.001", "T1078", "T1021.004", "T1036.005", "T1564.001"} <= ids
    assert "T1110.003" not in ids  # 10 tries on alice is guessing, not spraying


# ---------- AbuseIPDB ----------

@pytest.fixture
def abuseipdb(monkeypatch):
    monkeypatch.setattr(settings, "threat_intel_provider", "abuseipdb")
    monkeypatch.setattr(settings, "abuseipdb_api_key", "test-key")
    monkeypatch.setattr(threat_intel, "_cache", {})
    calls = []

    def use(answer):
        def fake(url, headers, timeout):
            calls.append((url, headers))
            if isinstance(answer, Exception):
                raise answer
            return answer
        monkeypatch.setattr(threat_intel, "_fetch", fake)
        return calls
    return use


def test_real_lookup_maps_fields_and_caches(abuseipdb):
    calls = abuseipdb({"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 87, "totalReports": 42,
                                "countryCode": "US", "usageType": "Data Center", "isp": "Example", "domain": "example.com",
                                "lastReportedAt": "2026-12-15T10:00:00+00:00"}})
    [r] = lookup_ips(["8.8.8.8"], "a_suspicious_login")
    assert (r.status.value, r.source, r.abuse_confidence_score, r.total_reports, r.country) == ("found", "abuseipdb", 87, 42, "US")
    assert "ipAddress=8.8.8.8" in calls[0][0] and calls[0][1]["Key"] == "test-key"
    lookup_ips(["8.8.8.8"], "a_suspicious_login")
    assert len(calls) == 1  # the second lookup came from the cache


def test_real_lookup_with_no_reports_is_not_found(abuseipdb):
    abuseipdb({"data": {"abuseConfidenceScore": 0, "totalReports": 0}})
    assert lookup_ips(["1.1.1.1"], "a_suspicious_login")[0].status.value == "not_found"


@pytest.mark.parametrize("failure", [
    urllib.error.HTTPError("u", 429, "Too Many", {}, io.BytesIO(b"")),
    urllib.error.HTTPError("u", 401, "Unauthorized", {}, io.BytesIO(b"")),
    urllib.error.URLError("timed out"),
    ValueError("not json"),
])
def test_real_lookup_failure_is_an_error_not_clean(abuseipdb, failure):
    abuseipdb(failure)
    [r] = lookup_ips(["8.8.4.4"], "a_suspicious_login")
    assert r.status.value == "error" and r.error


def test_missing_key_is_an_error(abuseipdb, monkeypatch):
    abuseipdb({"data": {}})
    monkeypatch.setattr(settings, "abuseipdb_api_key", "")
    assert lookup_ips(["8.8.4.4"], "a_suspicious_login")[0].error == "ABUSEIPDB_API_KEY is not set"


def test_documentation_ips_still_use_the_scenario_stub(abuseipdb):
    calls = abuseipdb({"data": {"abuseConfidenceScore": 1, "totalReports": 1}})
    results = lookup_ips(["203.0.113.10", "198.51.100.77"], "a_suspicious_login")
    assert [r.source for r in results] == ["abuseipdb_stub", "abuseipdb_stub"]
    assert [r.status.value for r in results] == ["found", "error"]
    assert calls == []


def test_answer_without_data_is_an_error(abuseipdb):
    abuseipdb({"errors": [{"detail": "bad"}]})
    assert lookup_ips(["8.8.8.8"], "x")[0].status.value == "error"


def test_placeholder_key_counts_as_missing():
    from app.config import Settings
    assert Settings(abuseipdb_api_key="your-abuseipdb-key").abuseipdb_api_key == ""
