"""LLM interface with a Gemini client and a fake client for tests."""

from ..config import Settings
from .base import LLMClient, LLMError
from .fake import FakeLLM
from .gemini import GeminiLLM


def describe_gemini_setup(settings: Settings) -> str:
    """One line: which key (shortened), model and SDK will be used, and where the key came from.
    A key exported in the shell wins over the one in .env, which is easy to miss."""
    import os

    from google import genai

    key = settings.gemini_api_key
    shown = f"{key[:4]}...{key[-4:]} ({len(key)} characters)" if len(key) > 8 else ("(empty)" if not key else "(too short)")
    source = "shell environment (overrides .env)" if os.environ.get("GEMINI_API_KEY") else ".env"
    fallback = settings.gemini_fallback_model or "none"
    return (f"Gemini: model {settings.gemini_model}, fallback {fallback}, key {shown} from {source}, "
            f"google-genai {genai.__version__}")


def get_llm(settings: Settings, fake_responses=None) -> LLMClient:
    """Pick the client named by LLM_PROVIDER in .env."""
    if settings.llm_provider == "gemini":
        return GeminiLLM(settings.gemini_api_key, settings.gemini_model,
                         timeout_seconds=settings.gemini_timeout_seconds,
                         fallback_model=settings.gemini_fallback_model,
                         max_retries=settings.gemini_max_retries,
                         thinking_level=settings.gemini_thinking_level)
    if settings.llm_provider == "fake":
        if fake_responses is None:
            raise LLMError("LLM_PROVIDER=fake needs canned responses (see fake_agent_output.json)")
        return FakeLLM(fake_responses)
    raise LLMError(f"Unknown LLM_PROVIDER {settings.llm_provider!r}; use 'gemini' or 'fake'")


__all__ = ["FakeLLM", "GeminiLLM", "describe_gemini_setup", "LLMClient", "LLMError", "get_llm"]
