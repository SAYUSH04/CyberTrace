from ...llm import LLMClient
from ...schemas import Claim
from ...schemas.five_agents import CorrelationResult
from ..base import StageRun, ask, evidence_prompt, load_prompt
from ..single.agent import AgentInput

SYSTEM = load_prompt("correlation")


def run(llm: LLMClient, data: AgentInput, observations: list[Claim], unknowns: list[str],
        previous: CorrelationResult | None = None, feedback: list[str] | None = None) -> StageRun[CorrelationResult]:
    earlier = {"observations": [c.model_dump(mode="json", exclude={"claim_type"}) for c in observations],
               "unknowns": unknowns}
    if previous:
        earlier["your_previous_answer"] = previous.model_dump(mode="json")
    return ask(llm, "correlation", SYSTEM, evidence_prompt(data, earlier, feedback), CorrelationResult)
