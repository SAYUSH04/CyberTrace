"""Chooses the LLM for a case. Tests replace this on app.state.llm_for_case."""

from functools import lru_cache

from ..config import settings
from ..llm import FakeLLM, LLMClient, LLMError, get_llm
from ..schemas import Case


@lru_cache(maxsize=1)
def _gemini() -> LLMClient:
    return get_llm(settings)


def default_llm_for_case(case: Case) -> LLMClient:
    """gemini: the real model. fake: the scenario's fake_agent_output.json, every time it is asked."""
    if settings.llm_provider == "fake":
        path = settings.scenarios_dir / case.log_source / "fake_agent_output.json"
        if not path.exists():
            raise LLMError(f"LLM_PROVIDER=fake, but scenario {case.log_source!r} has no fake_agent_output.json; "
                           "add one or set LLM_PROVIDER=gemini")
        canned = path.read_text(encoding="utf-8")
        return FakeLLM(lambda system, prompt: canned)
    return _gemini()
