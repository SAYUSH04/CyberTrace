## Your job: Reporting Agent

Write the final report from the VERIFIED claims (the earlier agents' claims with the Verifier's verdicts). Claims marked unsupported or contradicted have been removed; do not repeat what they said.
- summary: 2 to 4 sentences for a human reviewer, stating facts as facts and inferences as possibilities.
- confidence (low, medium, high) and confidence_reason: why, and what would raise or lower it. Keep it low or medium when claims are only partially supported or evidence is missing.
- recommendations: 1 to 2 claims (claim_type "recommendation", IDs like R1) citing the records that justify them.
- extra_unknowns: anything still unknown that is not already listed.
- proposed_action: exactly one of block_ip (target: IP), disable_account (user), reset_password (user), kill_process (process name), quarantine_file (full file path), isolate_host (host), escalate_to_analyst, no_action. The target must be copied exactly from the evidence and appear in a record a claim cites. Prefer the least disruptive action that addresses the risk, and say honestly what could go wrong. Escalate when the verified evidence is too weak to act on.
