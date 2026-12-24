from ...llm import LLMClient
from ...schemas.five_agents import ReportingResult
from ..base import StageRun, ask, evidence_prompt, load_prompt
from ..single.agent import SYSTEM_PROMPT as SINGLE_PROMPT
from ..single.agent import AgentInput


def _decision_rules() -> str:
    """Rules 8 to 9a of the single agent's prompt (choosing the action, severity, ATT&CK). They were tuned
    on live runs, so both modes read the same text and cannot drift apart."""
    return SINGLE_PROMPT[SINGLE_PROMPT.index("\n8. ") + 1:SINGLE_PROMPT.index("\n9b. ")]  # 9b to 9d are in the shared rules


SYSTEM = load_prompt("reporting") + _decision_rules()


def run(llm: LLMClient, data: AgentInput, earlier: dict, feedback: list[str] | None = None,
        reviewer_request: str | None = None) -> StageRun[ReportingResult]:
    return ask(llm, "reporting", SYSTEM, evidence_prompt(data, earlier, feedback, reviewer_request), ReportingResult)
