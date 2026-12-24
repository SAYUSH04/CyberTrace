"""The Verifier's AI half. The code checks run first (see agents/five.py) and outrank it:
only claims that passed them are sent here, so the AI can add doubt but never clear a failed check."""

from ...llm import LLMClient
from ...schemas import Claim
from ...schemas.five_agents import VerifierResult
from ..base import StageRun, ask, evidence_prompt, load_prompt
from ..single.agent import AgentInput

SYSTEM = load_prompt("verifier")


def run(llm: LLMClient, data: AgentInput, claims: list[Claim]) -> StageRun[VerifierResult]:
    earlier = {"claims_to_verify": [c.model_dump(mode="json") for c in claims]}
    return ask(llm, "verifier", SYSTEM, evidence_prompt(data, earlier), VerifierResult)
