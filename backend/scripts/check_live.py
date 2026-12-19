"""Day 23: one command that says whether CyberTrace is ready for real-time, real-data mode.

From the backend folder (venv active), after putting your keys in .env:

    python scripts/check_live.py            # checks keys, threat-intel services, ATT&CK data, lab, Wazuh
    python scripts/check_live.py --gemini   # also makes one real Gemini call

Every line says OK, MISSING (no key / not started) or FAILED (key or service problem), and what to do.
Each service is asked about one harmless indicator, so this uses at most one lookup of each free quota.
"""

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.attack.catalog import CATALOG_PATH, attack_version, catalog  # noqa: E402
from app.config import settings  # noqa: E402
from app.tools import feeds, threat_intel  # noqa: E402

GOOGLE_DNS = "8.8.8.8"  # well-known, harmless public IP
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # antivirus test file, not malware

results: list[tuple[str, str, str]] = []


def report(name: str, state: str, detail: str) -> None:
    results.append((name, state, detail))
    print(f"{state:<8} {name:<22} {detail}")


def check_service(name: str, key: str, signup: str, call) -> None:
    if not key:
        report(name, "MISSING", f"no key in .env (free key: {signup})")
        return
    try:
        detail = call()
    except (threat_intel.LookupFailed, feeds.LookupFailed) as exc:
        report(name, "FAILED", str(exc))
        return
    report(name, "OK", detail)


def abuseipdb() -> str:
    fields = threat_intel._abuseipdb(GOOGLE_DNS)
    return f"{GOOGLE_DNS}: abuse score {fields['abuse_confidence_score']}, {fields['total_reports']} reports"


def virustotal() -> str:
    body = threat_intel._virustotal("sha256", EICAR)
    if body is None:
        return "key works (EICAR test file not found, which is unusual)"
    return f"EICAR test file: {body.get('vt_malicious')} of {body.get('vt_engines')} engines flag it (expected: many)"


def otx() -> str:
    fields = feeds.otx("ip", GOOGLE_DNS)
    return f"{GOOGLE_DNS}: in {fields['otx_pulses'] if fields else 0} OTX pulses"


def abusech() -> str:
    fields = feeds.malwarebazaar("sha256", EICAR)
    return "key works (MalwareBazaar answered: " + ("sample known)" if fields else "EICAR not stored, as expected)")


def check_gemini(real_call: bool) -> None:
    if settings.llm_provider != "gemini":
        report("Gemini (agent)", "MISSING", f"LLM_PROVIDER={settings.llm_provider}; set LLM_PROVIDER=gemini in .env")
    if not settings.gemini_api_key:
        report("Gemini key", "MISSING", "no GEMINI_API_KEY (free key: https://aistudio.google.com/apikey)")
        return
    if not real_call:
        report("Gemini key", "OK", f"key present, model {settings.gemini_model} (add --gemini to test a real call)")
        return
    from pydantic import BaseModel

    from app.llm import GeminiLLM, LLMError

    class Ping(BaseModel):
        answer: str

    llm = GeminiLLM(settings.gemini_api_key, settings.gemini_model, timeout_seconds=settings.gemini_timeout_seconds,
                    fallback_model=settings.gemini_fallback_model, max_retries=settings.gemini_max_retries)
    try:
        llm.generate_json("Answer in JSON.", 'Reply with {"answer": "ok"}.', Ping)
    except LLMError as exc:
        report("Gemini key", "FAILED", str(exc))
        return
    report("Gemini key", "OK", f"real call worked ({llm.model_name})")


def check_container(name: str, container: str, how: str) -> None:
    try:
        done = subprocess.run([settings.lab_docker, "inspect", "-f", "{{.State.Running}}", container],
                              capture_output=True, text=True, timeout=15)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        report(name, "MISSING", "Docker not found or not answering (see docs/LAB.md)")
        return
    if done.stdout.strip() == "true":
        report(name, "OK", f"container {container} is running")
    else:
        report(name, "MISSING", f"container {container} is not running; start it with: {how}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gemini", action="store_true", help="also make one real Gemini call")
    args = parser.parse_args()

    results.clear()
    print("CyberTrace live readiness\n")
    check_gemini(args.gemini)
    providers = threat_intel.providers()
    report("THREAT_INTEL_PROVIDER", "OK" if providers - {"stub"} else "MISSING",
           ",".join(sorted(providers)) + ("" if providers - {"stub"} else
                                          "  (only stub data; e.g. THREAT_INTEL_PROVIDER=abuseipdb,virustotal,otx,abusech)"))
    check_service("AbuseIPDB", settings.abuseipdb_api_key, "https://www.abuseipdb.com/register", abuseipdb)
    check_service("VirusTotal", settings.virustotal_api_key, "https://www.virustotal.com/gui/join-us", virustotal)
    check_service("AlienVault OTX", settings.otx_api_key, "https://otx.alienvault.com", otx)
    check_service("abuse.ch", settings.abusech_api_key, "https://auth.abuse.ch", abusech)
    services = {"AbuseIPDB": "abuseipdb", "VirusTotal": "virustotal", "AlienVault OTX": "otx", "abuse.ch": "abusech"}
    for name, state, _ in results:
        if state == "OK" and name in services and services[name] not in providers:
            print(f"         note: {name} works but '{services[name]}' is not in THREAT_INTEL_PROVIDER, "
                  "so cases will not use it")

    if CATALOG_PATH.exists():
        report("MITRE ATT&CK data", "OK", f"v{attack_version()}, {len(catalog()['techniques'])} techniques "
                                          "(refresh: python scripts/update_attack.py)")
    else:
        report("MITRE ATT&CK data", "MISSING", "run: python scripts/update_attack.py")

    check_container("Docker lab", settings.lab_target_container, "python scripts/lab.py up")
    check_container("Wazuh manager", settings.wazuh_container, "see docs/WAZUH.md")
    report("Live monitor", "OK" if settings.monitor_enabled else "MISSING",
           "MONITOR_ENABLED=true" if settings.monitor_enabled else "set MONITOR_ENABLED=true in .env (docs/LIVE.md)")

    failed = [n for n, s, _ in results if s == "FAILED"]
    missing = [n for n, s, _ in results if s == "MISSING"]
    print(f"\n{len(results) - len(failed) - len(missing)} OK, {len(missing)} missing, {len(failed)} failed.")
    if failed:
        print("Fix the FAILED lines first: a failed service means the dashboard shows 'lookup failed' for it.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
