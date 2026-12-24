"""Day 26 (from Day 23's check_live.py): is CyberTrace ready for real-time, real-data mode?

Each check answers OK, MISSING (no key / not started) or FAILED (key or service problem), with a hint.
probe=False only looks at the settings and the containers; probe=True also asks each threat-intel
service about one harmless indicator (one lookup of each free quota).
"""

import subprocess

from .attack.catalog import CATALOG_PATH, attack_version, catalog
from .config import settings
from .host import collect as host
from .tools import feeds, threat_intel

GOOGLE_DNS = "8.8.8.8"  # well-known, harmless public IP
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # antivirus test file, not malware
SERVICES = {"AbuseIPDB": "abuseipdb", "VirusTotal": "virustotal", "AlienVault OTX": "otx", "abuse.ch": "abusech"}


def _abuseipdb() -> str:
    fields = threat_intel._abuseipdb(GOOGLE_DNS)
    return f"{GOOGLE_DNS}: abuse score {fields['abuse_confidence_score']}, {fields['total_reports']} reports"


def _virustotal() -> str:
    body = threat_intel._virustotal("sha256", EICAR)
    if body is None:
        return "key works (EICAR test file not found, which is unusual)"
    return f"EICAR test file: {body.get('vt_malicious')} of {body.get('vt_engines')} engines flag it (expected: many)"


def _otx() -> str:
    fields = feeds.otx("ip", GOOGLE_DNS)
    return f"{GOOGLE_DNS}: in {fields['otx_pulses'] if fields else 0} OTX pulses"


def _abusech() -> str:
    fields = feeds.malwarebazaar("sha256", EICAR)
    return "key works (MalwareBazaar answered: " + ("sample known)" if fields else "EICAR not stored, as expected)")


CALLS = {"AbuseIPDB": (_abuseipdb, "abuseipdb_api_key", "https://www.abuseipdb.com/register"),
         "VirusTotal": (_virustotal, "virustotal_api_key", "https://www.virustotal.com/gui/join-us"),
         "AlienVault OTX": (_otx, "otx_api_key", "https://otx.alienvault.com"),
         "abuse.ch": (_abusech, "abusech_api_key", "https://auth.abuse.ch")}


def _container(name: str, container: str, how: str) -> dict:
    try:
        done = subprocess.run([settings.lab_docker, "inspect", "-f", "{{.State.Running}}", container],
                              capture_output=True, text=True, timeout=15)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return _r(name, "MISSING", "Docker not found or not answering (see docs/LAB.md)", "real-time")
    if done.stdout.strip() == "true":
        return _r(name, "OK", f"container {container} is running", "real-time")
    return _r(name, "MISSING", f"container {container} is not running; start it with: {how}", "real-time")


def _r(name: str, state: str, detail: str, group: str) -> dict:
    return {"name": name, "state": state, "detail": detail, "group": group}


def _gemini(real_call: bool) -> list[dict]:
    out = []
    if settings.llm_provider != "gemini":
        out.append(_r("Gemini (agent)", "MISSING", f"LLM_PROVIDER={settings.llm_provider}; set LLM_PROVIDER=gemini in .env",
                      "AI"))
    if not settings.gemini_api_key:
        return [*out, _r("Gemini key", "MISSING", "no GEMINI_API_KEY (free key: https://aistudio.google.com/apikey)", "AI")]
    if not real_call:
        return [*out, _r("Gemini key", "OK", f"key present, model {settings.gemini_model}", "AI")]
    from .llm import GeminiLLM, LLMError

    llm = GeminiLLM(settings.gemini_api_key, settings.gemini_model, timeout_seconds=settings.gemini_timeout_seconds,
                    fallback_model=settings.gemini_fallback_model, max_retries=settings.gemini_max_retries,
                    thinking_level=settings.gemini_thinking_level)
    try:
        llm.ping()
    except LLMError as exc:
        return [*out, _r("Gemini key", "FAILED", str(exc), "AI")]
    return [*out, _r("Gemini key", "OK", f"real call worked ({llm.model_name})", "AI")]


def _real_sources(stored: dict[str, dict]) -> list[dict]:
    """Day 28: is anything real arriving? stored: live_events.stats()."""
    live = settings.data_mode == "live"
    out = [_r("Data mode", "OK" if live else "MISSING", "live: practice scenarios are off" if live
              else "DATA_MODE=demo also allows practice scenarios; set DATA_MODE=live", "real data")]
    names = {"this-computer": "This computer's logs", "wazuh": "Wazuh events"}
    for source, name in names.items():
        s = stored.get(source)
        if source == "this-computer" and settings.host_monitor == "off":
            out.append(_r(name, "MISSING", "set HOST_MONITOR=auto in .env (docs/REAL_DATA.md)", "real data"))
        elif s:
            out.append(_r(name, "OK", f"{s['events']} events from {s['machines']} computer(s), newest at "
                                      f"{s['last_event_at'][:19].replace('T', ' ')} UTC", "real data"))
        else:
            out.append(_r(name, "MISSING", "no events received yet", "real data"))
    for log, why in host.unavailable().items():
        out.append(_r(log, "FAILED", why, "real data"))
    return out


def run_checks(probe: bool = False, gemini_call: bool = False, stored: dict[str, dict] | None = None) -> list[dict]:
    results = _gemini(gemini_call)
    if stored is not None:
        results += _real_sources(stored)
    five = settings.agent_mode == "five"
    results.append(_r("Agent version", "OK", "five agents (AGENT_MODE=five), 5 to 8 LLM calls per case" if five
                      else "single agent (AGENT_MODE=single), usually 1 LLM call per case", "AI"))
    providers = threat_intel.providers()
    real = providers - {"stub"}
    results.append(_r("THREAT_INTEL_PROVIDER", "OK" if real else "MISSING", ",".join(sorted(providers)) + (
        "" if real else "  (only stub data; e.g. THREAT_INTEL_PROVIDER=abuseipdb,virustotal,otx,abusech)"), "real data"))
    for name, (call, key_name, signup) in CALLS.items():
        if not getattr(settings, key_name):
            results.append(_r(name, "MISSING", f"no key in .env (free key: {signup})", "real data"))
            continue
        if not probe:
            note = "" if SERVICES[name] in providers else f"; add {SERVICES[name]} to THREAT_INTEL_PROVIDER to use it"
            results.append(_r(name, "OK", f"key present (not tested){note}", "real data"))
            continue
        try:
            detail = call()
        except (threat_intel.LookupFailed, feeds.LookupFailed) as exc:
            results.append(_r(name, "FAILED", str(exc), "real data"))
            continue
        if SERVICES[name] not in providers:
            detail += f"; works but '{SERVICES[name]}' is not in THREAT_INTEL_PROVIDER, so cases will not use it"
        results.append(_r(name, "OK", detail, "real data"))
    if CATALOG_PATH.exists():
        results.append(_r("MITRE ATT&CK data", "OK", f"v{attack_version()}, {len(catalog()['techniques'])} techniques "
                                                     "(refresh: python scripts/update_attack.py)", "real data"))
    else:
        results.append(_r("MITRE ATT&CK data", "MISSING", "run: python scripts/update_attack.py", "real data"))
    results.append(_container("Docker lab", settings.lab_target_container, "python scripts/lab.py up"))
    results.append(_container("Wazuh manager", settings.wazuh_container, "python scripts/lab.py up --agents"))
    results.append(_r("Live monitor", "OK" if settings.monitor_enabled else "MISSING",
                      "MONITOR_ENABLED=true" if settings.monitor_enabled
                      else "set MONITOR_ENABLED=true in .env (docs/LIVE.md)", "real-time"))
    return results
