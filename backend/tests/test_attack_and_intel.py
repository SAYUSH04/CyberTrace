"""Day 16: ATT&CK mapping rules and the real AbuseIPDB client (HTTP mocked)."""

import io
import urllib.error

import pytest

from app.attack import map_techniques
from app.attack.mapping import RULES, TECHNIQUES
from app.config import settings
from app.scenarios import list_scenarios, load_scenario
from app.tools import threat_intel
from app.tools.threat_intel import IntelStatus, lookup_ips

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
    assert {"T1110.001", "T1078", "T1036.005", "T1564.001"} <= ids
    assert "T1021.004" not in ids  # the attacker came from outside: initial access, not lateral movement
    assert "T1110.003" not in ids  # 10 tries on alice is guessing, not spraying


def _ssh_events(source_ip, *outcomes):
    from datetime import UTC, datetime, timedelta

    from app.schemas import NormalisedEvent
    t0 = datetime(2026, 12, 20, 20, 11, 35, tzinfo=UTC)
    return [NormalisedEvent(event_id=f"E{i + 1}", timestamp=t0 + timedelta(seconds=i), source="auth_log", process="sshd",
                            event_type="successful_login" if o == "success" else "failed_login", outcome=o,
                            principal="alice", asset_id="lab-server-01", source_ip=source_ip)
            for i, o in enumerate(outcomes)]


@pytest.mark.parametrize("source_ip, outcomes, expected", [
    ("198.51.100.20", ["success"], False),                   # Alice's ordinary login (the 20 December report)
    ("192.168.1.20", ["success"], False),                    # ordinary login inside the network
    ("192.168.1.20", ["success"] + ["failure"] * 5, False),  # the login came before the guessing
    ("198.51.100.66", ["failure"] * 5 + ["success"], False),  # got in from outside: T1078
    ("192.168.1.20", ["failure"] * 2 + ["success"], False),  # someone mistyped their password
    ("192.168.1.66", ["failure"] * 5 + ["success"], True),   # one inside machine broke into another
])
def test_lateral_movement_needs_an_inside_machine_that_guessed_its_way_in(source_ip, outcomes, expected):
    events = _ssh_events(source_ip, *outcomes)
    techniques = map_techniques(load_scenario("a_suspicious_login").alert, events)
    assert ("T1021.004" in {t.technique_id for t in techniques}) is expected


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


# ---------- Day 21: official MITRE ATT&CK data ----------

def test_every_rule_uses_a_current_mitre_technique_with_the_official_name():
    from app.attack.catalog import catalog
    data = catalog()
    assert data["attack_version"] and len(data["techniques"]) > 500
    for tid, (name, tactic) in TECHNIQUES.items():
        assert tid not in data["retired"], f"{tid} is {data['retired'].get(tid)} in ATT&CK {data['attack_version']}"
        official = data["techniques"][tid]
        assert (name, tactic) == (official["full_name"], ", ".join(official["tactics"]))


def test_matched_techniques_carry_mitre_description_and_mitigations():
    sc = load_scenario("a_suspicious_login")
    t = next(t for t in map_techniques(sc.alert, sc.logs) if t.technique_id == "T1110.001")
    assert t.name == "Brute Force: Password Guessing" and t.tactic == "Credential Access"
    assert t.description.startswith("Adversaries") and "(Citation" not in t.description
    assert any(m.name == "Multi-factor Authentication" for m in t.mitigations)
    assert t.attack_version


def test_update_attack_compacts_a_stix_bundle():
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("update_attack", Path(__file__).parents[1] / "scripts" / "update_attack.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ref = lambda tid: [{"source_name": "mitre-attack", "external_id": tid}]  # noqa: E731
    bundle = {"objects": [
        {"type": "x-mitre-collection", "id": "c", "x_mitre_version": "99.0", "modified": "2027-01-01T00:00:00Z"},
        {"type": "x-mitre-tactic", "id": "t", "x_mitre_shortname": "credential-access", "name": "Credential Access"},
        {"type": "attack-pattern", "id": "ap1", "name": "Brute Force", "external_references": ref("T1110"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}],
         "description": "Adversaries may guess. (Citation: X) See [this](http://x).\n\nMore."},
        {"type": "attack-pattern", "id": "ap2", "name": "Password Guessing", "external_references": ref("T1110.001"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]},
        {"type": "attack-pattern", "id": "ap3", "name": "Old", "external_references": ref("T9999"), "revoked": True},
        {"type": "course-of-action", "id": "m1", "name": "Multi-factor Authentication", "external_references": ref("M1032")},
        {"type": "relationship", "id": "r", "relationship_type": "mitigates", "source_ref": "m1", "target_ref": "ap2",
         "description": "Use MFA. (Citation: Y)"},
    ]}
    out = mod.compact(bundle)
    assert out["attack_version"] == "99.0" and out["retired"] == {"T9999": "revoked"}
    assert out["techniques"]["T1110"]["description"] == "Adversaries may guess. See this."
    sub = out["techniques"]["T1110.001"]
    assert sub["full_name"] == "Brute Force: Password Guessing" and sub["tactics"] == ["Credential Access"]
    assert sub["mitigations"] == [{"id": "M1032", "name": "Multi-factor Authentication", "how": "Use MFA."}]


def test_the_agent_gets_the_techniques_and_mitre_mitigations_as_background():
    import json

    from app.agents.single.agent import AgentInput, build_prompt
    sc = load_scenario("l_ransomware")
    techniques = map_techniques(sc.alert, sc.logs)
    prompt = build_prompt(AgentInput(alert=sc.alert, events=sc.logs, threat_intel=[], attack_techniques=techniques))
    evidence = json.loads(prompt.split("<evidence>")[1].split("</evidence>")[0])
    t1490 = next(t for t in evidence["attack_techniques"] if t["technique_id"] == "T1490")
    assert t1490["name"] == "Inhibit System Recovery" and t1490["matched_event_ids"] == ["E1003"]
    assert any(m.startswith("M1053") for m in t1490["mitre_mitigations"])  # Data Backup


# ---------- Day 22: VirusTotal ----------

HASH = "a" * 64


def vt_body(malicious, engines=70, **attrs):
    stats = {"malicious": malicious, "suspicious": 0, "harmless": 0, "undetected": engines - malicious}
    return {"data": {"attributes": {"last_analysis_stats": stats, "reputation": -5, **attrs}}}


@pytest.fixture
def vt(monkeypatch):
    calls = []
    answers = {}

    def fake_fetch(url, headers, timeout):
        calls.append(url)
        assert headers["x-apikey"] == "test-key"
        answer = answers[url.rsplit("/", 1)[-1]]
        if isinstance(answer, int):
            raise urllib.error.HTTPError(url, answer, "err", {}, io.BytesIO(b"{}"))
        return answer
    monkeypatch.setattr(threat_intel, "_fetch", fake_fetch)
    monkeypatch.setattr(settings, "virustotal_api_key", "test-key")
    monkeypatch.setattr(settings, "threat_intel_provider", "virustotal")
    monkeypatch.setattr(settings, "virustotal_requests_per_minute", 100)
    threat_intel._vt_cache.clear()
    threat_intel._vt_calls.clear()
    return answers, calls


def test_virustotal_hash_ip_and_domain(vt):
    answers, calls = vt
    answers[HASH] = vt_body(41, 72, popular_threat_classification={"suggested_threat_label": "miner.xmrig/coinminer"},
                            type_description="ELF", meaningful_name="xmrig")
    answers["8.8.8.8"] = vt_body(0, as_owner="GOOGLE", country="US")
    answers["evil-pool.net"] = 404
    results = threat_intel.lookup_indicators(["8.8.8.8", "203.0.113.5"], [HASH.upper()], ["evil-pool.net", "x.example"],
                                             "none")
    by = {r.indicator: r for r in results}
    assert [r.intel_id for r in results] == ["T1", "T2", "T3", "T4", "T5"]
    assert [(r.indicator, r.source) for r in results[:3]] == [("8.8.8.8", "abuseipdb_stub"), ("203.0.113.5", "abuseipdb_stub"), ("8.8.8.8", "virustotal")]  # IPs first
    vt_ip = next(r for r in results if r.source == "virustotal" and r.indicator == "8.8.8.8")
    assert vt_ip.status == IntelStatus.NOT_FOUND and vt_ip.vt_engines == 70 and vt_ip.as_owner == "GOOGLE"
    h = by[HASH]
    assert (h.status, h.indicator_type, h.vt_malicious, h.vt_engines) == (IntelStatus.FOUND, "sha256", 41, 72)
    assert h.threat_label == "miner.xmrig/coinminer" and h.file_type == "ELF"
    assert by["evil-pool.net"].status == IntelStatus.NOT_FOUND and by["evil-pool.net"].vt_engines is None
    assert "x.example" not in by  # documentation domains are never sent out
    assert not any("203.0.113.5" in c for c in calls)  # nor documentation IPs
    threat_intel.lookup_indicators([], [HASH], [], "none")
    assert sum(HASH in c for c in calls) == 1  # cached


def test_virustotal_failures_are_unknown_not_clean(vt, monkeypatch):
    answers, calls = vt
    answers[HASH] = 429
    [r] = threat_intel.lookup_indicators([], [HASH], [], "none")
    assert r.status == IntelStatus.ERROR and "quota" in r.error
    monkeypatch.setattr(settings, "virustotal_requests_per_minute", 1)
    threat_intel._vt_calls.clear()
    answers["b" * 64] = vt_body(0)
    threat_intel.lookup_indicators([], ["b" * 64], [], "none")
    [r] = threat_intel.lookup_indicators([], ["c" * 64], [], "none")
    assert r.status == IntelStatus.ERROR and "4 lookups a minute" not in r.error and "a minute reached" in r.error
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    [r] = threat_intel.lookup_indicators([], ["d" * 64], [], "none")
    assert r.status == IntelStatus.ERROR and "VIRUSTOTAL_API_KEY" in r.error


def test_scenario_hash_gets_the_stub_virustotal_answer_in_a_case(client):
    case = client.post("/api/scenarios/i_cryptominer/submit").json()
    h = next(t for t in case["threat_intel"] if t["indicator_type"] == "sha256")
    assert h["source"] == "virustotal_stub" and h["vt_malicious"] == 41 and h["intel_id"] == "T3"
    assert case["evidence_check"]["valid"]


# ---------- Day 23: AlienVault OTX and abuse.ch ----------

@pytest.fixture
def feeds_mock(monkeypatch):
    from app.tools import feeds
    seen = []

    def get(url, headers, timeout):
        seen.append(("otx", url))
        assert headers["X-OTX-API-KEY"] == "otx-key"
        if "/IPv4/9.9.9.9/" in url:
            return {"pulse_info": {"count": 0, "pulses": []}, "country_name": "Switzerland", "asn": "AS19281 Quad9"}
        if "/domain/" in url:
            raise urllib.error.HTTPError(url, 500, "err", {}, io.BytesIO(b"{}"))
        return {"pulse_info": {"count": 3, "pulses": [
            {"name": "Cobalt Strike C2 servers", "tags": ["c2", "cobaltstrike"],
             "malware_families": [{"display_name": "Cobalt Strike"}]}]}, "country_name": "Netherlands"}

    def post(url, body, headers, timeout):
        assert headers["Auth-Key"] == "abuse-key"
        text = body.decode()
        seen.append(("abusech", url, text))
        if "mb-api" in url:
            return {"query_status": "ok", "data": [{"signature": "AgentTesla", "file_type": "exe",
                                                     "file_name": "invoice.exe", "tags": ["exe", "AgentTesla"]}]}
        if "evil.example-c2.net" in text:
            return {"query_status": "ok", "data": [{"malware_printable": "Cobalt Strike", "confidence_level": 100,
                                                     "threat_type_desc": "Botnet command and control", "tags": ["c2"]}]}
        return {"query_status": "no_result"}
    monkeypatch.setattr(feeds, "_get", get)
    monkeypatch.setattr(feeds, "_post", post)
    monkeypatch.setattr(settings, "otx_api_key", "otx-key")
    monkeypatch.setattr(settings, "abusech_api_key", "abuse-key")
    monkeypatch.setattr(settings, "threat_intel_provider", "otx,abusech")
    feeds._cache.clear()
    return seen


def test_otx_and_abusech_for_ips_hashes_and_domains(feeds_mock):
    results = threat_intel.lookup_indicators(["45.9.148.1", "9.9.9.9"], [HASH], ["evil.example-c2.net"], "none")
    got = {(r.indicator, r.source): r for r in results}
    otx_ip = got[("45.9.148.1", "alienvault_otx")]
    assert otx_ip.status == IntelStatus.FOUND and otx_ip.otx_pulses == 3 and otx_ip.malware_family == "Cobalt Strike"
    assert otx_ip.report_names == ["Cobalt Strike C2 servers"] and "c2" in otx_ip.tags
    assert got[("9.9.9.9", "alienvault_otx")].status == IntelStatus.NOT_FOUND  # 0 pulses
    assert got[("9.9.9.9", "threatfox")].status == IntelStatus.NOT_FOUND
    mb = got[(HASH, "malwarebazaar")]
    assert mb.status == IntelStatus.FOUND and mb.malware_family == "AgentTesla" and mb.file_name == "invoice.exe"
    tf = got[("evil.example-c2.net", "threatfox")]
    assert tf.status == IntelStatus.FOUND and tf.ioc_confidence == 100
    otx_domain = got[("evil.example-c2.net", "alienvault_otx")]
    assert otx_domain.status == IntelStatus.ERROR and "HTTP 500" in otx_domain.error  # unknown, not clean
    ids = [r.intel_id for r in results]
    assert ids == [f"T{i}" for i in range(1, len(results) + 1)]


def test_feeds_without_keys_are_failed_lookups(monkeypatch, feeds_mock):
    monkeypatch.setattr(settings, "otx_api_key", "")
    monkeypatch.setattr(settings, "abusech_api_key", "")
    results = threat_intel.lookup_indicators(["45.9.148.2"], [], [], "none")
    errors = {r.source: r.error for r in results if r.status == IntelStatus.ERROR}
    assert "OTX_API_KEY" in errors["alienvault_otx"] and "ABUSECH_API_KEY" in errors["threatfox"]


def test_check_live_reports_ok_missing_and_failed(monkeypatch, feeds_mock, capsys):
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("check_live", Path(__file__).parents[1] / "scripts" / "check_live.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(settings, "abuseipdb_api_key", "")
    monkeypatch.setattr(settings, "virustotal_api_key", "vt-key")
    monkeypatch.setattr(settings, "lab_docker", "no-such-docker-binary")

    def vt_down(kind, value):
        raise threat_intel.LookupFailed("VirusTotal: API key rejected")
    monkeypatch.setattr(threat_intel, "_virustotal", vt_down)
    monkeypatch.setattr("sys.argv", ["check_live.py"])
    assert mod.main() == 1  # a FAILED service makes the check fail
    states = {name: state for name, state, _ in mod.results}
    assert states["AbuseIPDB"] == "MISSING" and states["VirusTotal"] == "FAILED"
    assert states["AlienVault OTX"] == "OK" and states["abuse.ch"] == "OK"
    assert states["MITRE ATT&CK data"] == "OK" and states["Docker lab"] == "MISSING"
    assert "API key rejected" in capsys.readouterr().out
