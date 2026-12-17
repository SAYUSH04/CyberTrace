from pathlib import Path

from ...llm import LLMClient
from ..base import StageRun, load_prompt, run_structured, stage_prompt
from ..single.agent import AgentInput
from .schema import ReportingResult

SYSTEM = load_prompt(Path(__file__).parent)


def run_reporting(llm: LLMClient, data: AgentInput, earlier: dict, feedback: str | None = None,
                  reviewer_request: str | None = None) -> StageRun:
    prompt = stage_prompt(data, "write the final report and propose one action.", earlier=earlier,
                          feedback=feedback, reviewer_request=reviewer_request)
    return run_structured(llm, "Reporting", SYSTEM, prompt, ReportingResult)
