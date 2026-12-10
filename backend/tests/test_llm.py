import pytest

from app.config import Settings
from app.llm import FakeLLM, LLMError, get_llm


def test_factory_picks_fake():
    assert isinstance(get_llm(Settings(llm_provider="fake"), ["{}"]), FakeLLM)


def test_gemini_without_key_fails_clearly():
    with pytest.raises(LLMError, match="GEMINI_API_KEY"):
        get_llm(Settings(llm_provider="gemini", gemini_api_key=""))


def test_unknown_provider():
    with pytest.raises(LLMError):
        get_llm(Settings(llm_provider="other"))
