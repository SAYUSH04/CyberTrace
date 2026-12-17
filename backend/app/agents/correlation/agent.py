from pathlib import Path

from ...llm import LLMClient
from ...schemas.multi_agent import InvestigationResult, TriageResult
from ..base import StageRun, load_prompt, run_structured, stage_prompt
from ..single.agent import AgentInput
from .schema import CorrelationResult

SYSTEM = load_prompt(Path(__file__).parent)


def run_correlation(llm: LLMClient, data: AgentInput, triage: TriageResult, investigation: InvestigationResult,
                    feedback: str | None = None) -> StageRun:
    earlier = {"triage": triage.model_dump(mode="json"), "investigation": investigation.model_dump(mode="json")}
    prompt = stage_prompt(data, "build the timeline and the inferences.", earlier=earlier, feedback=feedback)
    return run_structured(llm, "Correlation", SYSTEM, prompt, CorrelationResult)
