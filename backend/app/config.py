"""Settings read from environment variables or the .env file.

Never put real keys in code. Copy .env.example to .env and fill it in.
"""

from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=REPO_ROOT / ".env", env_file_encoding="utf-8", extra="ignore")

    # "fake" returns canned answers (free, offline, for tests); "gemini" calls the real API.
    llm_provider: str = "fake"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    # Day 8: give up on a Gemini call after this many seconds so a slow answer can't hang the dashboard.
    gemini_timeout_seconds: float = 60.0
    # Day 9 (first live run): retry "busy" answers (503, 429) this many times, waiting 2 s, 4 s, 8 s...
    gemini_max_retries: int = 3
    # Then try this model instead (empty = no fallback). A lighter model is less often overloaded.
    gemini_fallback_model: str = "gemini-2.5-flash-lite"

    database_url: str = f"sqlite:///{REPO_ROOT / 'cybertrace.db'}"
    scenarios_dir: Path = REPO_ROOT / "data" / "scenarios"
    # MVP: alerts are investigated against this scenario's logs unless ?scenario= is given.
    default_scenario: str = "a_suspicious_login"

    # MVP only: one reviewer account. Replaced by real users and roles later.
    reviewer_username: str = "reviewer"
    reviewer_password: str = "change-me"

    @field_validator("gemini_api_key")
    @classmethod
    def _ignore_placeholder(cls, value: str) -> str:
        # Found on Day 7: the placeholder from .env.example was sent to Google as if it were a key.
        value = value.strip()
        return "" if value.startswith("your-") else value


settings = Settings()
