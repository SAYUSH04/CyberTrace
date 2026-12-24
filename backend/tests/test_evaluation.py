"""Day 12: the hallucination measurements themselves."""

import json

from app.evaluation import live, planted
from app.llm import FakeLLM, LLMError

from .helpers import canned_output


def test_every_planted_mistake_is_caught_and_correct_answers_pass():
    summary = planted.summarise(planted.run_planted())
    assert summary["planted"] >= 50
    assert summary["caught"] == summary["planted"]
    assert summary["false_alarms"] == 0
    # the Day 10 checks matter: the older checks alone miss a lot
    assert summary["caught_basic"] < summary["caught"]


def test_every_mutation_applies_to_at_least_one_scenario():
    trials = planted.run_planted()
    assert {t.mutation for t in trials} == {"none", *planted.MUTATIONS}


def test_live_metrics_count_the_first_answer_before_the_retry(make_client):
    """A model that hallucinates first and is fixed by the retry: first try fails, final passes."""
    bad = canned_output()
    bad["claims"][1]["statement"] = "The account user01 was compromised by a login from the same IP."
    answers = iter([json.dumps(bad), json.dumps(canned_output())])
    client = make_client(lambda case: FakeLLM(lambda system, prompt: next(answers)))
    runs = live.run_repeated(client, ["a_suspicious_login"], repeat=1, progress=lambda msg: None)
    s = live.summarise(runs)
    assert (s["first_try_pass"], s["final_pass"], s["answered"]) == (0, 1, 1)
    assert s["first_flagged"] == 1 and s["first_claims"] == len(bad["claims"])
    assert s["problem_rules"] == {"conclusion stated as observation": 1}
    assert s["expectations_met"] == 1
    assert s["severity_accuracy"] == {"correct": 1, "judged": 1} and s["action_accuracy"]["correct"] == 1


def test_live_metrics_record_a_case_with_no_report(make_client):
    def broken(case):
        raise LLMError("503 UNAVAILABLE")

    client = make_client(broken)
    runs = live.run_repeated(client, ["a_suspicious_login"], repeat=2, progress=lambda msg: None)
    s = live.summarise(runs)
    assert s["runs"] == 2 and s["answered"] == 0 and s["case_failures"] == 2
    assert "503" in runs[0].error


def test_evaluation_endpoint_measures_real_cases(make_client, monkeypatch):
    """Day 25: hallucination rate, reviewer agreement and outcomes from the cases in the database."""
    from app.config import settings
    from app.scenario_runner import run_scenario

    bad = canned_output()
    bad["claims"][1]["statement"] = "The account user01 was compromised by a login from the same IP."
    answers = iter([json.dumps(bad), json.dumps(canned_output()), json.dumps(canned_output())])
    client = make_client(lambda case: FakeLLM(lambda system, prompt: next(answers)))
    assert run_scenario(client, "a_suspicious_login").passed  # hallucinated first, fixed by the retry, approved
    assert run_scenario(client, "a_suspicious_login").passed  # right first time, approved
    monkeypatch.setattr(settings, "human_contain_seconds", 900.0)
    d = client.get("/api/evaluation").json()
    r = d["cases"]["all"]
    assert (r["analysed"], r["first_try_pass"], r["hallucination_rate"]) == (2, 1, 50.0)
    assert r["first_flagged"] == 1 and r["unsupported_claim_rate"] is not None
    assert (r["approved"], r["reviewer_agreement"], r["checks_effective"]) == (2, 100.0, 2)
    assert set(d["cases"]["by_source"]) == {"Practice scenarios"}
    assert d["human_baseline"]["contain"] == 900.0 and d["times_seconds"]["analyse"]["n"] == 2
    assert d["saved"]["planted"] is None or "summary" in d["saved"]["planted"]


def test_report_markdown_has_the_three_sections():
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("evaluate", Path(__file__).parents[1] / "scripts" / "evaluate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    rates = {k: None for k in ("first_try_pass_rate", "hallucination_rate", "unsupported_claim_rate", "final_pass_rate",
                               "evidence_coverage", "reviewer_agreement", "action_success_rate", "effective_rate")}
    counts = dict.fromkeys(("analysed", "first_flagged", "first_claims", "approved", "rejected", "checks_effective",
                            "checks_done"), 0)
    t = {"n": 0, "median": None, "max": None, "mean": None}
    md = mod.report_markdown({"cases": {"all": {**counts, **rates}, "by_source": {}},
                              "times_seconds": dict.fromkeys(("detect", "analyse", "decide", "contain"), t),
                              "human_baseline": {"analyse": None, "contain": 600, "note": "Sneha, lab brute force"},
                              "saved": {"planted": None, "live": None, "canned": None}})
    assert "## 1. Hallucination" in md and "## 2. Response time" in md and "## 3. Scenario runs" in md
    assert "600 s" in md and "Sneha, lab brute force" in md
