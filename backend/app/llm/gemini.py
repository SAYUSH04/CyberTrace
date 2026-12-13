"""Gemini client using Google's google-genai SDK."""

import logging

from google import genai
from google.genai import types
from pydantic import BaseModel

from .base import LLMError

log = logging.getLogger(__name__)


def _is_timeout(exc: BaseException) -> bool:
    """True if the error (or what caused it) is a timeout, e.g. httpx.ReadTimeout."""
    while exc is not None:
        if isinstance(exc, TimeoutError) or "timeout" in type(exc).__name__.lower():
            return True
        exc = exc.__cause__ or exc.__context__
    return False


class GeminiLLM:
    def __init__(self, api_key: str, model_name: str, temperature: float = 0.2, timeout_seconds: float = 60.0):
        if not api_key:
            raise LLMError("GEMINI_API_KEY is empty. Add it to .env or set LLM_PROVIDER=fake.")
        if timeout_seconds <= 0:
            raise LLMError("GEMINI_TIMEOUT_SECONDS must be more than 0")
        # The SDK counts the timeout in milliseconds. Without it a stuck call waits forever.
        self.timeout_seconds = timeout_seconds
        self._client = genai.Client(api_key=api_key,
                                    http_options=types.HttpOptions(timeout=int(timeout_seconds * 1000)))
        self.model_name = model_name
        self._temperature = temperature

    def generate_json(self, system: str, prompt: str, schema: type[BaseModel]) -> str:
        config = {
            "system_instruction": system,
            "temperature": self._temperature,
            "response_mime_type": "application/json",
            "response_schema": schema,
        }
        try:
            response = self._client.models.generate_content(model=self.model_name, contents=prompt, config=config)
        except Exception as exc:
            if _is_timeout(exc):  # retrying would just double the wait
                raise LLMError(f"Gemini did not answer within {self.timeout_seconds:g} s; try again later") from exc
            # Some models reject parts of a JSON schema. Fall back to JSON mode with the
            # schema written into the prompt; the agent still validates the answer.
            log.warning("Gemini call with response_schema failed (%s); retrying in plain JSON mode", exc)
            config.pop("response_schema")
            schema_text = schema.model_json_schema()
            try:
                response = self._client.models.generate_content(
                    model=self.model_name,
                    contents=f"{prompt}\n\nAnswer with JSON that follows this JSON Schema exactly:\n{schema_text}",
                    config=config,
                )
            except Exception as exc2:
                if _is_timeout(exc2):
                    raise LLMError(f"Gemini did not answer within {self.timeout_seconds:g} s; try again later") from exc2
                raise LLMError(f"Gemini call failed: {exc2}") from exc2
        text = response.text
        if not text:
            raise LLMError("Gemini returned an empty answer (possibly blocked by safety filters)")
        return text
