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


def test_live_metrics_record_a_case_with_no_report(make_client):
    def broken(case):
        raise LLMError("503 UNAVAILABLE")

    client = make_client(broken)
    runs = live.run_repeated(client, ["a_suspicious_login"], repeat=2, progress=lambda msg: None)
    s = live.summarise(runs)
    assert s["runs"] == 2 and s["answered"] == 0 and s["case_failures"] == 2
    assert "503" in runs[0].error
