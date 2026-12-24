"""Chooses the LLM for a case. Tests replace this on app.state.llm_for_case."""

from collections.abc import Callable
from functools import lru_cache

from ..agents.offline import OfflineFiveAgents
from ..config import settings
from ..lab import LAB_SOURCE
from ..lab.analyst import lab_report
from ..llm import FakeLLM, LLMClient, LLMError, get_llm
from ..origin import REAL, origin_of
from ..schemas import Case


def offline_llm(report: Callable[[str], str]) -> LLMClient:
    """A fake LLM for the current AGENT_MODE. report: prompt -> the single agent's answer as JSON."""
    if settings.agent_mode == "five":
        return OfflineFiveAgents(report)
    return FakeLLM(lambda system, prompt: report(prompt))


@lru_cache(maxsize=1)
def _gemini() -> LLMClient:
    return get_llm(settings)


def default_llm_for_case(case: Case) -> LLMClient:
    """gemini: the real model. fake: the scenario's fake_agent_output.json, every time it is asked."""
    if settings.llm_provider == "fake":
        if origin_of(case) == REAL:
            raise LLMError("this case is about a real computer, and LLM_PROVIDER=fake only has canned answers; "
                           "set LLM_PROVIDER=gemini in .env, restart the backend and run the agent again")
        if case.log_source in (LAB_SOURCE, "wazuh"):  # lab logs are new every time: build the answer from the evidence
            return offline_llm(lab_report)
        path = settings.scenarios_dir / case.log_source / "fake_agent_output.json"
        if not path.exists():
            raise LLMError(f"LLM_PROVIDER=fake, but scenario {case.log_source!r} has no fake_agent_output.json; "
                           "add one or set LLM_PROVIDER=gemini")
        canned = path.read_text(encoding="utf-8")
        return offline_llm(lambda prompt: canned)
    return _gemini()
