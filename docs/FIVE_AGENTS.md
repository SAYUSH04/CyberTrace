# The five-agent version

**Status:** built and tested with offline answers. It has not been run with real Gemini yet, so there is no
accuracy number for it. The single agent is still the default.

## How it works

```text
alert -> Triage -> Investigation -> Correlation -> Verifier -> Reporting -> evidence check -> human review
                        ^                ^            |
                        +----------------+---(once)---+  rejected claims go back to be corrected
```

| Agent | Sees | Returns |
| --- | --- | --- |
| Triage | Only the alert | Category, preliminary severity, questions for the logs |
| Investigation | Logs, threat intel, Triage's questions | Observations (facts with record IDs), unknowns |
| Correlation | Logs, observations | Timeline, hypotheses, affected entities |
| Verifier | Logs, the claims | A verdict on every claim |
| Reporting | Verified claims and only the records they cite | Summary, severity, confidence, one proposed action |

Everything after the report (evidence check, policy, approval, action, post-check) is the same as before.

## Why it should hallucinate less

1. Code checks every claim first (does the ID exist, does the record contain that IP?). No AI can overrule a failed check.
2. A separate Verifier, which did not write the claims, compares each one with the records.
3. A claim that is still rejected after one correction is removed. Reporting never sees it.
4. Code fills in what it knows for certain: event times, failed lookups, missing log sources.

Rejected claims are not hidden: the case page lists each one with the reason.

"Should" is the right word until the live comparison below has been run.

## What it costs

| | Single agent | Five agents |
| --- | --- | --- |
| Gemini calls per case | usually 1 | 5 when nothing is rejected, up to 8 with the correction round |
| If the final evidence check fails | 1 more call | 1 more call (only Reporting repeats) |

Invalid JSON answers add calls in both versions. With the live monitor on, a growing attack is analysed again and
again, so set `MONITOR_REANALYSE_SECONDS=120` or more in `.env` when you use five agents.

## Try it without a key

From the repo root, with the virtual environment active:

```bash
python backend/scripts/run_agent.py --fake --agents five
```

You should see five lines, one per agent, then the report. These are canned answers: they show that the steps
work, not how good the agents are.

## Compare the two versions with real Gemini

1. Check the key: `python backend/scripts/check_gemini.py`
2. Try one case first (5 to 8 calls):

   ```bash
   python backend/scripts/evaluate.py live a_suspicious_login --agents five --repeat 1
   ```

3. Run all 17 scenarios once with each version. The first is about 17 calls, the second about 85 to 136:

   ```bash
   python backend/scripts/evaluate.py live --agents single --repeat 1
   python backend/scripts/evaluate.py live --agents five --repeat 1
   ```

4. Put them side by side:

   ```bash
   python backend/scripts/evaluate.py compare
   ```

   The Evaluation page shows the same table.

One run per scenario is a first look. Use `--repeat 3` for both before you quote numbers in the review.

**What is fair to compare:** severity, action, key evidence, expectations met, runs with no report, time and calls.
**What is not:** "first answer passes the evidence check" and the hallucination rate built on it. Those checks already
ran inside the five-agent workflow, so the score is high by design. The scenarios were also used to tune the single
agent's prompt, so it has a small home advantage.

## Use it in the dashboard

In `.env` set:

```text
AGENT_MODE=five
```

Restart the backend. New cases show a "Five agents" box above the claims. The System health page shows which version
is on. To go back, set `AGENT_MODE=single` and restart. Old cases open in both modes.

## Where the code is

- `backend/app/agents/five.py`: the workflow
- `backend/app/agents/<agent>/prompt.md`: each agent's job; `agents/shared_rules.md` holds the rules for all five
- `backend/app/schemas/five_agents.py`: what each agent must return
- `backend/tests/test_five_agents.py`: tests, including invented claims and a stubborn agent
