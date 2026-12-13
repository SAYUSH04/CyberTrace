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


# ---------- Day 8: Gemini timeout ----------

class _FakeModels:
    def __init__(self, error):
        self.error = error
        self.calls = 0

    def generate_content(self, **kwargs):
        self.calls += 1
        raise self.error


def test_gemini_client_gets_the_timeout_in_milliseconds():
    llm = get_llm(Settings(llm_provider="gemini", gemini_api_key="test-key", gemini_timeout_seconds=12))
    assert llm.timeout_seconds == 12
    assert llm._client._api_client._http_options.timeout == 12_000


def test_gemini_timeout_fails_fast_without_a_second_call():
    import httpx

    from app.schemas import AgentResult

    llm = get_llm(Settings(llm_provider="gemini", gemini_api_key="test-key", gemini_timeout_seconds=5))
    models = _FakeModels(httpx.ReadTimeout("timed out"))
    llm._client = type("C", (), {"models": models})()
    with pytest.raises(LLMError, match="did not answer within 5 s"):
        llm.generate_json("system", "prompt", AgentResult)
    assert models.calls == 1  # no JSON-mode retry after a timeout


def test_gemini_zero_timeout_is_refused():
    with pytest.raises(LLMError, match="more than 0"):
        get_llm(Settings(llm_provider="gemini", gemini_api_key="test-key", gemini_timeout_seconds=0))
