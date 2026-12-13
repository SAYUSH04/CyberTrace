from datetime import UTC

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


def test_fake_provider_without_canned_answer_is_a_clear_llm_error(monkeypatch):
    from datetime import datetime

    from app.orchestrator import llm_provider
    from app.scenarios import load_scenario
    from app.schemas import Case, CaseStatus

    monkeypatch.setattr(llm_provider.settings, "llm_provider", "fake")
    now = datetime.now(UTC)
    case = Case(case_id="C", status=CaseStatus.ANALYSING, alert=load_scenario("a_suspicious_login").alert,
                log_source="no_such_scenario", created_at=now, updated_at=now)
    with pytest.raises(LLMError, match="fake_agent_output.json"):
        llm_provider.default_llm_for_case(case)


def test_placeholder_key_counts_as_missing():
    assert Settings(gemini_api_key="your-gemini-api-key-here").gemini_api_key == ""
    with pytest.raises(LLMError, match="GEMINI_API_KEY"):
        get_llm(Settings(llm_provider="gemini", gemini_api_key="your-gemini-api-key-here"))
