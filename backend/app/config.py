"""Settings read from environment variables or the .env file.

Never put real keys in code. Copy .env.example to .env and fill it in.
"""

from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=REPO_ROOT / ".env", env_file_encoding="utf-8", extra="ignore")

    # "fake" returns canned answers (free, offline, for tests); "gemini" calls the real API.
    llm_provider: str = "fake"
    gemini_api_key: str = ""
    # 20 Dec: gemini-2.5-flash is "no longer available to new users" (404), so new keys need a Gemini 3.x model.
    gemini_model: str = "gemini-3.5-flash-lite"
    # Day 8: give up on a Gemini call after this many seconds so a slow answer can't hang the dashboard.
    gemini_timeout_seconds: float = 60.0
    # Day 9 (first live run): retry "busy" answers (503, 429) this many times, waiting 2 s, 4 s, 8 s...
    gemini_max_retries: int = 3
    # Gemini 3.x: how much the model reasons before it answers (minimal, low, medium, high; empty = Google's default,
    # which is "minimal" for flash-lite). More reasoning is slower but uses the same number of requests.
    gemini_thinking_level: Literal["", "minimal", "low", "medium", "high"] = "medium"
    # Then try this model instead (empty = no fallback). A lighter model is less often overloaded.
    gemini_fallback_model: str = ""

    # Phase 3: "single" = one agent does the analysis (the measured baseline); "five" = Triage, Investigation,
    # Correlation, Verifier and Reporting agents (docs/FIVE_AGENTS.md). Everything after the analysis is the same.
    agent_mode: Literal["single", "five"] = "single"

    # Day 28: "live" = real machines and the attack lab only: practice scenarios are refused and hidden.
    # "demo" = the practice scenarios can be submitted too. Real cases never get canned AI answers in either mode.
    data_mode: Literal["live", "demo"] = "live"
    # Watch the computer CyberTrace runs on (docs/REAL_DATA.md): "off", "auto", "windows" or "linux".
    # From WSL, "auto" reads both the Windows event logs and the Linux log.
    host_monitor: Literal["off", "auto", "windows", "linux"] = "off"
    host_interval_seconds: float = 15.0
    host_lookback_hours: float = 24.0  # the first check reads this far back
    live_event_days: int = 14  # real events are kept this long (cases keep their own copy of the evidence)
    max_events_per_case: int = 60  # a real machine can match thousands of events; the most relevant are used
    # Protects the free Gemini quota: above this, new cases wait as RECEIVED, most severe first.
    monitor_max_analyses_per_hour: int = 20

    database_url: str = f"sqlite:///{REPO_ROOT / 'cybertrace.db'}"
    scenarios_dir: Path = REPO_ROOT / "data" / "scenarios"
    # MVP: alerts are investigated against this scenario's logs unless ?scenario= is given.
    default_scenario: str = "a_suspicious_login"

    # Day 14: the Docker attack lab (lab/docker-compose.yml). Names must match the compose file.
    lab_docker: str = "docker"
    lab_target_container: str = "ct-lab-target"
    lab_attacker_container: str = "ct-lab-attacker"
    lab_employee_container: str = "ct-lab-employee"
    lab_host: str = "lab-server-01"
    lab_attacker_ip: str = "198.51.100.66"
    lab_employee_ip: str = "198.51.100.20"
    lab_users: list[str] = ["alice", "bob"]
    # After a lab action, wait this long for the attacker's retry to reach the logs before checking.
    lab_verify_wait_seconds: float = 2.0

    # Day 16: IP reputation. "stub" answers from each scenario's threat_intel.json (offline, repeatable).
    # "abuseipdb" asks the real AbuseIPDB API for public IPs (free key: https://www.abuseipdb.com/register);
    # documentation-range IPs (scenarios, lab) still use the stub, because they are not real addresses.
    threat_intel_provider: str = "stub"
    abuseipdb_api_key: str = ""
    abuseipdb_max_age_days: int = 90
    abuseipdb_timeout_seconds: float = 10.0
    abuseipdb_cache_seconds: int = 3600  # the free plan allows 1000 checks a day: do not ask twice in an hour
    # Day 22: VirusTotal for file hashes, IPs and domains. Turn it on by adding it to the provider list,
    # e.g. THREAT_INTEL_PROVIDER=abuseipdb,virustotal (free key: https://www.virustotal.com/gui/join-us).
    virustotal_api_key: str = ""
    virustotal_timeout_seconds: float = 15.0
    virustotal_cache_seconds: int = 86400
    virustotal_requests_per_minute: int = 4  # the free public API allows 4 a minute and 500 a day
    # Day 23: AlienVault OTX (free key: https://otx.alienvault.com, Settings) and abuse.ch ThreatFox +
    # MalwareBazaar (free Auth-Key: https://auth.abuse.ch). Add "otx" and/or "abusech" to the provider list.
    otx_api_key: str = ""
    abusech_api_key: str = ""
    feeds_timeout_seconds: float = 10.0
    feeds_cache_seconds: int = 3600

    # Day 17: Wazuh SIEM. By default the lab's Wazuh container is read with docker exec;
    # set WAZUH_ALERTS_FILE to read an alerts.json file instead (a Wazuh installed elsewhere).
    # Day 25: a human baseline for the evaluation, measured by the team on the same lab attack (seconds)
    human_analyse_seconds: float | None = None
    human_contain_seconds: float | None = None
    human_baseline_note: str = ""
    wazuh_container: str = "ct-lab-wazuh"
    # Day 27: real actions on laptops through Wazuh active response. ONLY the laptops named here (their Wazuh
    # agent names, comma list) can be changed, and only if they also have the CyberTrace script installed.
    wazuh_ar_hosts: str = ""
    wazuh_api_user: str = ""      # empty: read lab/wazuh/api.env (made by lab.py up --agents)
    wazuh_api_password: str = ""
    wazuh_ar_verify_seconds: float = 45.0
    # Live laptop demo (docs/LIVE_LAPTOP_DEMO.md): internal IPs (comma list) that block_ip MAY block, e.g. a
    # teammate's laptop on the same Wi-Fi that plays the attacker. Every other internal IP stays protected.
    blockable_internal_ips: str = ""
    wazuh_alerts_file: str = ""
    wazuh_min_level: int = 10  # Wazuh alerts at or above this level open a case

    # Day 18: live monitoring. When enabled, the backend reads the lab, its sensor and Wazuh every
    # few seconds and opens cases by itself; analysis runs in the background.
    monitor_enabled: bool = False
    monitor_interval_seconds: float = 5.0
    # An attack still in progress keeps adding events. Re-analyse an open case for more of the
    # same at most this often (saves LLM calls); a new rule or higher severity re-analyses at once.
    monitor_reanalyse_seconds: float = 30.0

    # MVP only: one reviewer account. Replaced by real users and roles later.
    reviewer_username: str = "reviewer"
    reviewer_password: str = "change-me"

    @field_validator("agent_mode", "data_mode", "host_monitor", "gemini_thinking_level", mode="before")
    @classmethod
    def _tidy_mode(cls, value: str, info) -> str:
        # "Five" or a stray space still works; a typo is an error
        return str(value).strip().lower() or cls.model_fields[info.field_name].default

    @field_validator("gemini_api_key", "gemini_model", "gemini_fallback_model", "abuseipdb_api_key", "virustotal_api_key", "otx_api_key", "abusech_api_key")
    @classmethod
    def _ignore_placeholder(cls, value: str) -> str:
        # Found on Day 7: the placeholder from .env.example was sent to Google as if it were a key.
        # 20 Dec: also drop quotes and a Windows line ending (\r) pasted with the key or model name.
        value = value.strip().strip('"').strip("'").strip()
        return "" if value.startswith("your-") else value


settings = Settings()
