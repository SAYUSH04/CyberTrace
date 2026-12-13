"""Gemini client using Google's google-genai SDK.

Found in the first live run (13 Dec):
- Gemini refused `response_schema=<Pydantic model>` with 400 "Unknown name additional_properties",
  because our models forbid extra fields. We now send the plain JSON Schema through
  `response_json_schema`, which supports additionalProperties, anyOf and $ref.
- 503 UNAVAILABLE ("model is experiencing high demand") and 429 (quota) are temporary, so they
  are retried with growing waits, then the fallback model is tried.
"""

import logging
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
        return f"{exc.code} {exc.status}: {(exc.message or '')[:200]}"
    return f"{type(exc).__name__}: {str(exc)[:200]}"


class GeminiLLM:
    def __init__(self, api_key: str, model_name: str, temperature: float = 0.2, timeout_seconds: float = 60.0,
                 fallback_model: str = "", max_retries: int = 3, retry_base_seconds: float = 2.0,
                 sleep: Callable[[float], None] = time.sleep):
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

    # ---------- one model, with retries ----------

    def _call(self, model: str, contents: str, config: dict):
        """Call one model. Retry temporary errors (503, 429...) with waits of 2 s, 4 s, 8 s..."""
        for attempt in range(self._max_retries + 1):
            try:
                return self._client.models.generate_content(model=model, contents=contents, config=config)
            except errors.APIError as exc:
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

    # ---------- the LLMClient interface ----------

    def generate_json(self, system: str, prompt: str, schema: type[BaseModel]) -> str:
        json_schema = schema.model_json_schema()
        config = {
            "system_instruction": system,
            "temperature": self._temperature,
            "response_mime_type": "application/json",
            "response_json_schema": json_schema,
        }
        try:
            model, response = self._call_with_fallback(prompt, config)
        except Exception as exc:
            if _is_timeout(exc):  # retrying would just double the wait
                raise LLMError(f"Gemini did not answer within {self.timeout_seconds:g} s; try again later") from exc
            if not (isinstance(exc, errors.APIError) and exc.code == 400):
                raise LLMError(f"Gemini call failed: {_short(exc)}") from exc
            # 400 = the request itself was refused (e.g. a schema keyword this model does not
            # support). Fall back to JSON mode with the schema in the prompt; the agent still
            # validates the answer.
            log.warning("Gemini refused the JSON schema (%s); retrying in plain JSON mode", _short(exc))
            config.pop("response_json_schema")
            contents = f"{prompt}\n\nAnswer with JSON that follows this JSON Schema exactly:\n{json_schema}"
            try:
                model, response = self._call_with_fallback(contents, config)
            except Exception as exc2:
                if _is_timeout(exc2):
                    raise LLMError(f"Gemini did not answer within {self.timeout_seconds:g} s; try again later") from exc2
                raise LLMError(f"Gemini call failed: {_short(exc2)}") from exc2
        self.model_name = model
        text = response.text
        if not text:
            raise LLMError("Gemini returned an empty answer (possibly blocked by safety filters)")
        return text
