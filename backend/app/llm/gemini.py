"""Gemini client using Google's google-genai SDK.

Found in the first live run (13 Dec):
- Gemini refused `response_schema=<Pydantic model>` with 400 "Unknown name additional_properties",
  because our models forbid extra fields. We now send the plain JSON Schema through
  `response_json_schema`, which supports additionalProperties, anyOf and $ref.
- 503 UNAVAILABLE ("model is experiencing high demand") and 429 (quota) are temporary, so they
  are retried with growing waits, then the fallback model is tried.

Found on 20 Dec (new keys starting "AQ.", new Google projects):
- gemini-2.5-flash answers 404 "no longer available to new users", so the default is now
  gemini-3.5-flash-lite. A 404 now lists the models the key CAN use.
- Every error now says what to do (wrong key, blocked project, unknown model, quota), and a refused
  key is no longer mistaken for a refused JSON schema.
- Gemini 3 and later ignore `temperature` (Google says it will become a 400), so it is only sent
  to Gemini 1.x / 2.x models.
"""

import logging
import re
import time
from collections.abc import Callable

from google import genai
from google.genai import errors, types
from pydantic import BaseModel

from .base import LLMError

log = logging.getLogger(__name__)

# 429 = too many requests / quota, 500 = internal, 503 = overloaded, 504 = deadline exceeded
RETRYABLE_CODES = {429, 500, 503, 504}


def _is_timeout(exc: BaseException) -> bool:
    """True if the error (or what caused it) is a timeout, e.g. httpx.ReadTimeout."""
    while exc is not None:
        if isinstance(exc, TimeoutError) or "timeout" in type(exc).__name__.lower():
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def _short(exc: Exception) -> str:
    if isinstance(exc, errors.APIError):
        return f"{exc.code} {exc.status}: {(exc.message or '')[:300]}"
    return f"{type(exc).__name__}: {str(exc)[:300]}"


def _details(exc: errors.APIError) -> str:
    """Message + status + the 'reason' fields Google puts in error.details (e.g. API_KEY_INVALID)."""
    return f"{exc.status} {exc.message} {exc.details}".upper()


def _is_key_problem(exc: Exception) -> bool:
    if not isinstance(exc, errors.APIError):
        return False
    text = _details(exc)
    return exc.code in (401, 403) or "API_KEY" in text or "API KEY" in text


def sends_temperature(model: str) -> bool:
    """Gemini 3 and later ignore temperature (and will refuse it); older models still use it."""
    m = re.search(r"gemini-(\d+)", model)
    return bool(m) and int(m.group(1)) < 3


class Ping(BaseModel):
    """A tiny schema for checking that the key and model work."""
    answer: str


class GeminiLLM:
    def __init__(self, api_key: str, model_name: str, temperature: float = 0.2, timeout_seconds: float = 60.0,
                 fallback_model: str = "", max_retries: int = 3, retry_base_seconds: float = 2.0,
                 sleep: Callable[[float], None] = time.sleep, thinking_level: str = ""):
        if not api_key:
            raise LLMError("GEMINI_API_KEY is empty. Add it to .env or set LLM_PROVIDER=fake.")
        if timeout_seconds <= 0:
            raise LLMError("GEMINI_TIMEOUT_SECONDS must be more than 0")
        # The SDK counts the timeout in milliseconds. Without it a stuck call waits forever.
        self.timeout_seconds = timeout_seconds
        self._client = genai.Client(api_key=api_key,
                                    http_options=types.HttpOptions(timeout=int(timeout_seconds * 1000)))
        self.primary_model = model_name
        self.fallback_model = fallback_model.strip()
        self.model_name = model_name  # the model that gave the last answer (shown on the case)
        self._temperature = temperature
        self._max_retries = max(0, max_retries)
        self._retry_base = retry_base_seconds
        self._sleep = sleep
        self._thinking_level = thinking_level

    # ---------- one model, with retries ----------

    def _call(self, model: str, contents: str, config: dict):
        """Call one model. Retry temporary errors (503, 429...) with waits of 2 s, 4 s, 8 s..."""
        if sends_temperature(model):
            config = {**config, "temperature": self._temperature}
        elif self._thinking_level:  # Day 28: Gemini 3.x only; flash-lite otherwise answers with minimal reasoning
            config = {**config, "thinking_config": {"thinking_level": self._thinking_level.upper()}}
        for attempt in range(self._max_retries + 1):
            try:
                return self._client.models.generate_content(model=model, contents=contents, config=config)
            except errors.APIError as exc:
                if exc.code == 400 and "thinking_config" in config and "THINKING" in _details(exc):
                    log.warning("Gemini %s refused thinking level %s; using its default", model, self._thinking_level)
                    config = {k: v for k, v in config.items() if k != "thinking_config"}
                    self._thinking_level = ""
                    return self._call(model, contents, config)
                if exc.code not in RETRYABLE_CODES or attempt == self._max_retries:
                    raise
                wait = self._retry_base * (2 ** attempt)
                log.warning("Gemini %s busy (%s); retry %d of %d in %.0f s",
                            model, _short(exc), attempt + 1, self._max_retries, wait)
                self._sleep(wait)
        raise AssertionError("unreachable")

    def _call_with_fallback(self, contents: str, config: dict):
        try:
            return self.primary_model, self._call(self.primary_model, contents, config)
        except errors.APIError as exc:
            if exc.code in RETRYABLE_CODES and self.fallback_model and self.fallback_model != self.primary_model:
                log.warning("Gemini %s still unavailable (%s); trying fallback model %s",
                            self.primary_model, _short(exc), self.fallback_model)
                return self.fallback_model, self._call(self.fallback_model, contents, config)
            raise

    # ---------- explaining errors ----------

    def _available_models(self) -> list[str]:
        try:
            names = []
            for m in self._client.models.list():
                actions = getattr(m, "supported_actions", None) or []
                name = (m.name or "").removeprefix("models/")
                if "gemini" in name and (not actions or "generateContent" in actions):
                    names.append(name)
            return sorted(names)
        except Exception:  # only used to make an error message more helpful
            return []

    def _hint(self, exc: Exception, model: str) -> str:
        """One sentence on what to do about this error (added to the error message)."""
        if not isinstance(exc, errors.APIError):
            return "Check the internet connection, then run: python backend/scripts/check_gemini.py"
        text = _details(exc)
        # An unknown "AQ." key gives 401 ACCESS_TOKEN_TYPE_UNSUPPORTED, an unknown "AIza" key 400 API_KEY_INVALID.
        if "SERVICE_BLOCKED" in text or "SERVICE_DISABLED" in text or exc.code == 403:
            return ("The key's Google project may not use the Gemini API. In https://aistudio.google.com/apikey "
                    "create a key in a new project and put it in .env.")
        if _is_key_problem(exc):
            return ("Google refused the key. In https://aistudio.google.com/apikey open the key and press "
                    "'Copy key' (the list only shows a shortened key), then put it in .env as "
                    "GEMINI_API_KEY=<key> with no quotes or spaces. A key exported in the shell wins over .env: "
                    "run 'unset GEMINI_API_KEY' if you exported an old one.")
        if exc.code == 404:
            models = self._available_models()
            listed = f" Models this key can use: {', '.join(models[:12])}." if models else ""
            return f"Model {model!r} is not available to this key. Set GEMINI_MODEL in .env to another model.{listed}"
        if exc.code == 429:
            return ("Over the free quota. Wait a minute (or until tomorrow for a daily limit), or run with a longer "
                    "--pause.")
        if exc.code in (500, 503, 504):
            return "Google is busy. Try again in a few minutes, or set GEMINI_FALLBACK_MODEL."
        return ""

    def _error(self, exc: Exception) -> LLMError:
        if _is_timeout(exc):  # retrying would just double the wait
            return LLMError(f"Gemini did not answer within {self.timeout_seconds:g} s; try again later")
        hint = self._hint(exc, self.primary_model)
        return LLMError(f"Gemini call to {self.primary_model} failed: {_short(exc)}" + (f" -> {hint}" if hint else ""))

    def ping(self) -> str:
        """One tiny real call. Returns the model that answered; raises LLMError with the reason."""
        self.generate_json("Answer in JSON.", 'Reply with {"answer": "ok"}.', Ping)
        return self.model_name

    # ---------- the LLMClient interface ----------

    def generate_json(self, system: str, prompt: str, schema: type[BaseModel]) -> str:
        json_schema = schema.model_json_schema()
        config = {
            "system_instruction": system,
            "response_mime_type": "application/json",
            "response_json_schema": json_schema,
        }
        try:
            model, response = self._call_with_fallback(prompt, config)
        except Exception as exc:
            refused_schema = (isinstance(exc, errors.APIError) and exc.code == 400 and not _is_key_problem(exc))
            if not refused_schema or _is_timeout(exc):
                raise self._error(exc) from exc
            # 400 = the request itself was refused (e.g. a schema keyword this model does not
            # support). Fall back to JSON mode with the schema in the prompt; the agent still
            # validates the answer.
            log.warning("Gemini refused the JSON schema (%s); retrying in plain JSON mode", _short(exc))
            config.pop("response_json_schema")
            contents = f"{prompt}\n\nAnswer with JSON that follows this JSON Schema exactly:\n{json_schema}"
            try:
                model, response = self._call_with_fallback(contents, config)
            except Exception as exc2:
                raise self._error(exc2) from exc2
        self.model_name = model
        text = response.text
        if not text:
            raise LLMError("Gemini returned an empty answer (possibly blocked by safety filters)")
        return text
