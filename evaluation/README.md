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
