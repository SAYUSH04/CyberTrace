"""Gemini client using Google's google-genai SDK."""

import logging

from google import genai
from pydantic import BaseModel

from .base import LLMError

log = logging.getLogger(__name__)


class GeminiLLM:
    def __init__(self, api_key: str, model_name: str, temperature: float = 0.2):
        if not api_key:
            raise LLMError("GEMINI_API_KEY is empty. Add it to .env or set LLM_PROVIDER=fake.")
        self._client = genai.Client(api_key=api_key)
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
                raise LLMError(f"Gemini call failed: {exc2}") from exc2
        text = response.text
        if not text:
            raise LLMError("Gemini returned an empty answer (possibly blocked by safety filters)")
        return text
