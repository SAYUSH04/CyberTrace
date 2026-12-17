import pytest

from app.db import repository as repo
from app.db.session import Database
from app.scenarios import load_scenario
from app.schemas import CaseStatus


@pytest.fixture
def session(tmp_path):
    yield from Database(f"sqlite:///{tmp_path / 'r.db'}").session()


def test_allowed_transition_is_saved_and_audited(session):
    case = repo.create_case(session, load_scenario("a_suspicious_login").alert, "a_suspicious_login")
    case = repo.update_case(session, case, CaseStatus.ANALYSING)
    assert repo.get_case(session, case.case_id).status == CaseStatus.ANALYSING
    assert repo.get_audit(session, case.case_id)[-1]["data"] == {"from": "RECEIVED", "to": "ANALYSING"}


def test_disallowed_transition_is_refused(session):
    case = repo.create_case(session, load_scenario("a_suspicious_login").alert, "a_suspicious_login")
    with pytest.raises(repo.InvalidTransition):
        repo.update_case(session, case, CaseStatus.APPROVED)  # skipping analysis and review
    assert repo.get_case(session, case.case_id).status == CaseStatus.RECEIVED


def _raw_update(session, case_id, change):
    from app.db.models import CaseRow
    row = session.get(CaseRow, case_id)
    data = dict(row.data)
    change(data)
    row.data = data
    session.commit()


def test_a_case_saved_before_day_11_still_loads(session):
    """Old cybertrace.db rows have decisions without report_version (reported by the team on 17 Dec)."""
    case = repo.create_case(session, load_scenario("a_suspicious_login").alert, "a_suspicious_login")
    old_decision = {"decision": "approve", "reviewer": "reviewer", "reason": "old", "action_type": "block_ip",
                    "target": "203.0.113.10", "case_id": case.case_id, "decided_at": "2026-12-16T18:57:35.987159Z"}
    _raw_update(session, case.case_id, lambda d: d.update(decision=old_decision))
    loaded = repo.get_case(session, case.case_id)
    assert loaded.decision.report_version == 1
    assert [c.case_id for c in repo.list_cases(session)] == [case.case_id]


def test_an_unreadable_old_case_is_skipped_in_the_list(session):
    good = repo.create_case(session, load_scenario("a_suspicious_login").alert, "a_suspicious_login")
    bad = repo.create_case(session, load_scenario("a_suspicious_login").alert, "a_suspicious_login")
    _raw_update(session, bad.case_id, lambda d: d.pop("alert"))
    assert [c.case_id for c in repo.list_cases(session)] == [good.case_id]
