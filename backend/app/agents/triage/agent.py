from pathlib import Path

from ...llm import LLMClient
from ..base import StageRun, load_prompt, run_structured, stage_prompt
from ..single.agent import AgentInput
from .schema import TriageResult

SYSTEM = load_prompt(Path(__file__).parent)


def run_triage(llm: LLMClient, data: AgentInput) -> StageRun:
    prompt = stage_prompt(data, "triage this alert.", include_evidence=False)
    return run_structured(llm, "Triage", SYSTEM, prompt, TriageResult)
