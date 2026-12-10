"""A pretend LLM for tests and offline demos. Returns answers you give it."""

from collections.abc import Callable

from pydantic import BaseModel

from .base import LLMError


class FakeLLM:
    model_name = "fake"

    def __init__(self, responses: list[str] | Callable[[str, str], str]):
        """responses: answers returned in order, or a function (system, prompt) -> answer."""
        self._responses = responses
        self.calls: list[dict] = []  # what the agent sent, for tests to inspect

    def generate_json(self, system: str, prompt: str, schema: type[BaseModel]) -> str:
        self.calls.append({"system": system, "prompt": prompt, "schema": schema.__name__})
        if callable(self._responses):
            return self._responses(system, prompt)
        if not self._responses:
            raise LLMError("FakeLLM has no responses left")
        return self._responses.pop(0)
