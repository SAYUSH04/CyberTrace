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


# ---------- Day 9: first live run (400 schema, 503 busy) ----------

class _Resp:
    def __init__(self, text):
        self.text = text


class _ScriptedModels:
    """Plays back a list of outcomes: an exception to raise or text to return."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def generate_content(self, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": dict(config)})
        out = self.outcomes.pop(0)
        if isinstance(out, Exception):
            raise out
        return _Resp(out)


def _api_error(code, status):
    from google.genai import errors
    return errors.APIError(code, {"error": {"code": code, "message": f"{status} test", "status": status}})


def _gemini(outcomes, **kwargs):
    from app.llm import GeminiLLM

    waits = []
    llm = GeminiLLM("test-key", "gemini-2.5-flash", sleep=waits.append, **kwargs)
    models = _ScriptedModels(outcomes)
    llm._client = type("C", (), {"models": models})()
    return llm, models, waits


def test_schema_is_sent_as_plain_json_schema():
    """The 400 'Unknown name additional_properties' came from response_schema=<Pydantic model>."""
    from app.schemas import AgentResult

    llm, models, _ = _gemini(['{"ok": true}'])
    assert llm.generate_json("s", "p", AgentResult) == '{"ok": true}'
    config = models.calls[0]["config"]
    assert "response_schema" not in config
    assert config["response_json_schema"] == AgentResult.model_json_schema()


def test_busy_model_is_retried_with_growing_waits():
    from app.schemas import AgentResult

    llm, models, waits = _gemini([_api_error(503, "UNAVAILABLE"), _api_error(429, "RESOURCE_EXHAUSTED"), "{}"])
    assert llm.generate_json("s", "p", AgentResult) == "{}"
    assert waits == [2.0, 4.0]
    assert llm.model_name == "gemini-2.5-flash"


def test_fallback_model_is_used_when_still_busy():
    from app.schemas import AgentResult

    busy = [_api_error(503, "UNAVAILABLE") for _ in range(3)]
    llm, models, waits = _gemini([*busy, "{}"], max_retries=2, fallback_model="gemini-2.5-flash-lite")
    assert llm.generate_json("s", "p", AgentResult) == "{}"
    assert [c["model"] for c in models.calls] == ["gemini-2.5-flash"] * 3 + ["gemini-2.5-flash-lite"]
    assert llm.model_name == "gemini-2.5-flash-lite"  # recorded on the case as agent_model


def test_busy_without_fallback_gives_a_clear_error():
    from app.schemas import AgentResult

    llm, models, _ = _gemini([_api_error(503, "UNAVAILABLE")] * 2, max_retries=1, fallback_model="")
    with pytest.raises(LLMError, match="503 UNAVAILABLE"):
        llm.generate_json("s", "p", AgentResult)
    assert len(models.calls) == 2


def test_refused_schema_falls_back_to_json_mode_without_retrying():
    from app.schemas import AgentResult

    llm, models, waits = _gemini([_api_error(400, "INVALID_ARGUMENT"), "{}"])
    assert llm.generate_json("s", "p", AgentResult) == "{}"
    assert waits == []  # a 400 is not temporary
    assert "response_json_schema" not in models.calls[1]["config"]
    assert "JSON Schema" in models.calls[1]["contents"]


def test_wrong_key_is_not_retried():
    from app.schemas import AgentResult

    llm, models, waits = _gemini([_api_error(403, "PERMISSION_DENIED")])
    with pytest.raises(LLMError, match="403"):
        llm.generate_json("s", "p", AgentResult)
    assert waits == [] and len(models.calls) == 1


# ---------- 20 Dec: new keys ("AQ."), Gemini 3 models, clear errors ----------

def test_default_model_is_available_to_new_keys():
    from app.config import Settings

    s = Settings(_env_file=None)
    assert s.gemini_model == "gemini-3.5-flash-lite" and s.gemini_fallback_model == ""


def test_quotes_and_windows_line_ending_are_removed(monkeypatch):
    from app.config import Settings

    monkeypatch.setenv("GEMINI_API_KEY", '"AQ.abc"\r')
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.5-flash-lite\r")
    s = Settings(_env_file=None)
    assert s.gemini_api_key == "AQ.abc" and s.gemini_model == "gemini-3.5-flash-lite"


def test_temperature_only_sent_to_old_models():
    from app.schemas import AgentResult

    llm, models, _ = _gemini(["{}"])
    llm.generate_json("s", "p", AgentResult)
    assert "temperature" in models.calls[0]["config"]  # gemini-2.5-flash
    llm, models, _ = _gemini(["{}"])
    llm.primary_model = "gemini-3.5-flash-lite"
    llm.generate_json("s", "p", AgentResult)
    assert "temperature" not in models.calls[0]["config"]


def test_refused_key_is_not_mistaken_for_a_refused_schema():
    from app.schemas import AgentResult

    llm, models, _ = _gemini([_api_error(400, "INVALID_ARGUMENT API_KEY_INVALID")])
    with pytest.raises(LLMError, match="Copy key"):
        llm.generate_json("s", "p", AgentResult)
    assert len(models.calls) == 1


def test_unknown_model_lists_the_models_the_key_can_use():
    from app.schemas import AgentResult

    llm, models, _ = _gemini([_api_error(404, "NOT_FOUND")])
    listed = [type("M", (), {"name": f"models/{n}", "supported_actions": ["generateContent"]})()
              for n in ["gemini-3.5-flash-lite", "gemini-3.6-flash"]]
    models.list = lambda: listed
    with pytest.raises(LLMError, match="gemini-3.5-flash-lite, gemini-3.6-flash"):
        llm.generate_json("s", "p", AgentResult)


def test_live_summary_says_why_runs_failed():
    from app.evaluation import live

    run = live.Run(scenario="a", attempt=1, model=None, seconds=0.4, status="FAILED", expectations_met=False,
                   first_valid=None, final_valid=None, error="Case failed: Gemini call failed: 401 UNAUTHENTICATED")
    s = live.summarise([run, run])
    assert s["errors"] == {run.error: 2}
    assert "401 UNAUTHENTICATED | 2" in live.to_markdown(s, "t")


def test_live_summary_lists_failed_checks_and_wrong_actions():
    from app.evaluation import live

    run = live.Run(scenario="l_ransomware", attempt=1, model="m", seconds=1, status="CLOSED", expectations_met=False,
                   first_valid=True, final_valid=True,
                   failed_checks=["action acceptable: kill_process encrypt.exe", "final status: CLOSED"])
    s = live.summarise([run])
    assert s["failed_checks"] == {"action acceptable": 1, "final status": 1}
    assert s["wrong_actions"] == {"l_ransomware: kill_process encrypt.exe": 1}
    assert "l_ransomware: kill_process encrypt.exe | 1" in live.to_markdown(s, "t")
