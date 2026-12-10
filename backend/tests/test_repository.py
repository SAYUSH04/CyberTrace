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
