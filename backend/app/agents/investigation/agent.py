from ...llm import LLMClient
from ...schemas.five_agents import InvestigationResult, TriageResult
from ..base import StageRun, ask, evidence_prompt, load_prompt
from ..single.agent import AgentInput

SYSTEM = load_prompt("investigation")


def run(llm: LLMClient, data: AgentInput, triage: TriageResult, previous: InvestigationResult | None = None,
        feedback: list[str] | None = None, reviewer_request: str | None = None) -> StageRun[InvestigationResult]:
    earlier = {"triage": triage.model_dump(mode="json")}
    if previous:
        earlier["your_previous_answer"] = previous.model_dump(mode="json")
    prompt = evidence_prompt(data, earlier, feedback, reviewer_request)
    return ask(llm, "investigation", SYSTEM, prompt, InvestigationResult)
