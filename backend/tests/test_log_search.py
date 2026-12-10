from app.scenarios import load_scenario
from app.tools.log_search import SearchQuery, SearchStatus, search_scenario_logs


def test_scenario_a_finds_related_events_and_skips_noise():
    alert = load_scenario("a_suspicious_login").alert
    result = search_scenario_logs("a_suspicious_login", SearchQuery.for_alert(alert))
    ids = [e.event_id for e in result.events]
    assert result.status == SearchStatus.OK
    assert {"E101", "E102", "E103", "E104", "E105", "E106", "E108", "E109"} <= set(ids)
    assert "E107" not in ids and "E110" not in ids  # other users and hosts
    assert ids == [e.event_id for e in sorted(result.events, key=lambda e: e.timestamp)]


def test_no_match_is_empty_not_error():
    alert = load_scenario("a_suspicious_login").alert.model_copy(
        update={"user": "nobody", "host": "nowhere", "source_ip": "192.0.2.1"})
    result = search_scenario_logs("a_suspicious_login", SearchQuery.for_alert(alert))
    assert result.status == SearchStatus.EMPTY
    assert result.events == []


def test_missing_source_is_error_not_empty():
    alert = load_scenario("a_suspicious_login").alert
    result = search_scenario_logs("does_not_exist", SearchQuery.for_alert(alert))
    assert result.status == SearchStatus.ERROR
    assert result.error
