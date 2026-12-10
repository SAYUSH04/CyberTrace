from app.tools.threat_intel import IntelStatus, is_external_ip, lookup_ips


def test_found_error_and_not_found_are_distinct():
    results = lookup_ips(["203.0.113.10", "198.51.100.77", "192.0.2.9"], "a_suspicious_login")
    assert [(r.intel_id, r.status) for r in results] == [
        ("T1", IntelStatus.FOUND), ("T2", IntelStatus.ERROR), ("T3", IntelStatus.NOT_FOUND)]
    assert results[0].abuse_confidence_score == 87
    assert results[1].error and results[1].abuse_confidence_score is None


def test_internal_and_duplicate_ips_are_skipped():
    results = lookup_ips(["10.0.0.12", "203.0.113.10", "203.0.113.10", "not-an-ip"], "a_suspicious_login")
    assert [r.indicator for r in results] == ["203.0.113.10"]


def test_is_external_ip():
    assert is_external_ip("8.8.8.8") and is_external_ip("203.0.113.10")
    assert not is_external_ip("10.0.0.1") and not is_external_ip("127.0.0.1")
