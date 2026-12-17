"""The Verifier: deterministic checks outrank the LLM.

1. Code runs the claim-by-claim evidence checks. A claim that fails one is
   "unsupported" (decided_by "code"), whatever the LLM later says.
2. The LLM reviews every claim. Its verdict counts only for claims that passed
   the code checks, and it can only add doubt, never clear a failed check.
3. A claim the LLM did not review is "insufficient": silence is not support.
"""

from pathlib import Path

from ...evidence import check_claims
from ...llm import LLMClient
from ...schemas.agent_result import Claim
from ..base import StageRun, load_prompt, run_structured, stage_prompt
from ..single.agent import AgentInput
from .schema import ClaimStatus, ClaimVerdict, VerifierResult

SYSTEM = load_prompt(Path(__file__).parent)


def verify_claims(llm: LLMClient, data: AgentInput, claims: list[Claim], round_: int = 1
                  ) -> tuple[list[ClaimVerdict], StageRun]:
    code = check_claims(claims, data.alert, data.events, data.threat_intel)
    earlier = {"claims_to_verify": [c.model_dump(mode="json") for c in claims]}
    run = run_structured(llm, "Verifier", SYSTEM, stage_prompt(data, "review every claim.", earlier=earlier),
                         VerifierResult)
    reviews = {r.claim_id: r for r in run.result.reviews}
    verdicts = []
    for c in claims:
        if code[c.claim_id]:
            verdicts.append(ClaimVerdict(claim_id=c.claim_id, status=ClaimStatus.UNSUPPORTED, decided_by="code",
                                         reason="; ".join(code[c.claim_id]), round=round_))
        elif c.claim_id in reviews:
            r = reviews[c.claim_id]
            verdicts.append(ClaimVerdict(claim_id=c.claim_id, status=r.status, decided_by="verifier",
                                         reason=r.reason, round=round_))
        else:
            verdicts.append(ClaimVerdict(claim_id=c.claim_id, status=ClaimStatus.INSUFFICIENT, decided_by="verifier",
                                         reason="the Verifier did not review this claim", round=round_))
    return verdicts, run
