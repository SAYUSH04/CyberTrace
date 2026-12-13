"""Day 1 check: can we reach Gemini and get JSON back in our own schema?

1. Put GEMINI_API_KEY in the .env file at the repo root.
2. From the backend folder run:  python scripts/check_gemini.py
Expected output: a line starting with "OK" and a short JSON answer.

Day 9: uses the same Gemini client as the app (JSON schema, retries on 503/429, fallback model),
so if this passes, the agent's calls should work too.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pydantic import BaseModel, ConfigDict

from app.config import settings
from app.llm import GeminiLLM, LLMError


class Ping(BaseModel):
    model_config = ConfigDict(extra="forbid")  # like our real schemas: this is what caused the 400 on Day 9

    category: str
    severity: str
    reason: str


def main() -> int:
    if not settings.gemini_api_key:
        print("ERROR: GEMINI_API_KEY is empty. Copy .env.example to .env and add your key.")
        return 1
    llm = GeminiLLM(settings.gemini_api_key, settings.gemini_model,
                    timeout_seconds=settings.gemini_timeout_seconds,
                    fallback_model=settings.gemini_fallback_model, max_retries=settings.gemini_max_retries)
    prompt = (
        "Classify this security alert. Answer only in the given JSON schema.\n"
        "Alert: 5 failed logins for user01 from 203.0.113.10, then one success."
    )
    try:
        text = llm.generate_json("You are a security analyst.", prompt, Ping)
    except LLMError as exc:
        print(f"ERROR calling {settings.gemini_model}: {exc}")
        print("Check the key, and that GEMINI_MODEL names a model your key can use.")
        return 1
    ping = Ping.model_validate_json(text)
    print(f"OK  model={llm.model_name}")
    print(ping.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
