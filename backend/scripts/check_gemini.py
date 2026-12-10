"""Day 1 check: can we reach Gemini and get JSON back in our own schema?

1. Put GEMINI_API_KEY in the .env file at the repo root.
2. From the backend folder run:  python scripts/check_gemini.py
Expected output: a line starting with "OK" and a short JSON answer.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from google import genai  # noqa: E402
from pydantic import BaseModel  # noqa: E402

from app.config import settings  # noqa: E402


class Ping(BaseModel):
    category: str
    severity: str
    reason: str


def main() -> int:
    if not settings.gemini_api_key:
        print("ERROR: GEMINI_API_KEY is empty. Copy .env.example to .env and add your key.")
        return 1
    client = genai.Client(api_key=settings.gemini_api_key)
    prompt = (
        "Classify this security alert. Answer only in the given JSON schema.\n"
        "Alert: 5 failed logins for user01 from 203.0.113.10, then one success."
    )
    try:
        response = client.models.generate_content(
            model=settings.gemini_model,
            contents=prompt,
            config={"response_mime_type": "application/json", "response_schema": Ping},
        )
    except Exception as exc:
        print(f"ERROR calling {settings.gemini_model}: {exc}")
        print("Check the key, and that GEMINI_MODEL names a model your key can use.")
        return 1
    ping = Ping.model_validate_json(response.text)
    print(f"OK  model={settings.gemini_model}")
    print(ping.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
