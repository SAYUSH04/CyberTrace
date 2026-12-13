"""LLM interface with a Gemini client and a fake client for tests."""

from ..config import Settings
from .base import LLMClient, LLMError
from .fake import FakeLLM
from .gemini import GeminiLLM


def get_llm(settings: Settings, fake_responses=None) -> LLMClient:
    """Pick the client named by LLM_PROVIDER in .env."""
    if settings.llm_provider == "gemini":
        return GeminiLLM(settings.gemini_api_key, settings.gemini_model,
                         timeout_seconds=settings.gemini_timeout_seconds,
                         fallback_model=settings.gemini_fallback_model,
                         max_retries=settings.gemini_max_retries)
    if settings.llm_provider == "fake":
        if fake_responses is None:
            raise LLMError("LLM_PROVIDER=fake needs canned responses (see fake_agent_output.json)")
        return FakeLLM(fake_responses)
    raise LLMError(f"Unknown LLM_PROVIDER {settings.llm_provider!r}; use 'gemini' or 'fake'")


__all__ = ["FakeLLM", "GeminiLLM", "LLMClient", "LLMError", "get_llm"]
