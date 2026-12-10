"""The one interface every agent uses to talk to a language model.

Agents never import Gemini directly. That keeps tests free and offline
(FakeLLM) and lets the team swap providers without touching agent code.
"""

from typing import Protocol

from pydantic import BaseModel


class LLMError(Exception):
    """The model could not be reached or returned nothing usable."""


class LLMClient(Protocol):
    model_name: str

    def generate_json(self, system: str, prompt: str, schema: type[BaseModel]) -> str:
        """Return the model's answer as a JSON string shaped like `schema`.

        The caller validates the JSON; this method only fetches it.
        """
        ...
