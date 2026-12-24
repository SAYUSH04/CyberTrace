# Evaluation: measuring hallucinations

Two measurements, both run from `backend` with the venv active. Results are saved in `evaluation/results/`
as a Markdown table (for the report) and JSON (every run, for checking).

## 1. Planted-error test (no API key needed)

```bash
python scripts/evaluate.py planted
```

Takes each scenario's correct agent answer, plants **one** known mistake in a copy (an invented event ID, a wrong
timestamp, an invented IP, "compromised" stated as a fact, a failed lookup called "clean", a block on an IP no claim
cites, ...) and runs the evidence check. It reports how many planted mistakes are caught, how many the checks from
before Day 10 would have caught, and whether any correct answer is wrongly flagged (false alarms).

Honest limit: the mistakes were designed together with the checks, so a high score shows the checks work as
intended, not that they catch every hallucination a real model makes. That is what the live test is for.

## 2. Repeat runs with the real model

```bash
python scripts/evaluate.py live --repeat 3            # needs LLM_PROVIDER=gemini and a key in .env
python scripts/evaluate.py live --canned --repeat 1   # quick check with canned answers
```

Runs every scenario through the whole pipeline several times (10 s apart to stay under the free quota) and reports:

| Metric | Meaning |
| --- | --- |
| First answer passes the evidence check | How often the model's first answer has no evidence problems (lower = more hallucination) |
| Passes after the one retry | How often feeding the problems back fixes them |
| Unsupported claim rate | Claims flagged by the check / all claims, in first answers (section 18 of the knowledge file) |
| Evidence coverage | Claims that cite at least one record / all claims |
| Scenario expectations met | The checks in each scenario's `expected.json`: key evidence cited, noise not cited, right action, right final status |

It also counts which rules the first answers broke most, which tells us what to fix in the prompt.
The same scenario can give different answers each run, so use `--repeat 3` or more before drawing conclusions.

Phase 3: `live --agents five` tests the five-agent version and `compare` puts the latest run of each version side by
side. See [docs/FIVE_AGENTS.md](../docs/FIVE_AGENTS.md) for which rows are a fair comparison.

## 3. Real cases and the project report (Day 25)

The dashboard's **Evaluation** page (and `GET /api/evaluation`) measures every case in the database,
including Docker lab and Wazuh cases, where there is no answer key:

| Metric | Meaning |
| --- | --- |
| Hallucination rate | First AI answers that failed the evidence check (at least one claim not backed by a record) |
| Unsupported claims | Claims flagged by the check / all claims, in first answers |
| Passed after one retry | Reports that pass after the automatic retry |
| Evidence coverage | Claims citing at least one record |
| Reviewer agreed | Approved / (approved + rejected): on real cases the human reviewer is the judge |
| Actions effective | Approved actions whose post-action check found the activity stopped |
| Response time | Detect, analyse, decide, contain (median and worst), next to a human baseline |

Scenario runs add accuracy against the answer key: severity, action and target, key evidence cited.

The human baseline is not invented: time a team member doing the same lab attack by hand and put the
seconds in `.env` (`HUMAN_ANALYSE_SECONDS`, `HUMAN_CONTAIN_SECONDS`, `HUMAN_BASELINE_NOTE`).

```bash
python scripts/evaluate.py report     # writes evaluation/results/<date>-report.md: paste it into the report
```
