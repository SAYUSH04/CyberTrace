from pathlib import Path

from ...llm import LLMClient
from ...schemas.multi_agent import TriageResult
from ..base import StageRun, load_prompt, run_structured, stage_prompt
from ..single.agent import AgentInput
from .schema import InvestigationResult

SYSTEM = load_prompt(Path(__file__).parent)


def run_investigation(llm: LLMClient, data: AgentInput, triage: TriageResult, feedback: str | None = None,
                      reviewer_request: str | None = None) -> StageRun:
    prompt = stage_prompt(data, "answer Triage's questions with observations.",
                          earlier={"triage": triage.model_dump(mode="json")}, feedback=feedback,
                          reviewer_request=reviewer_request)
    return run_structured(llm, "Investigation", SYSTEM, prompt, InvestigationResult)
