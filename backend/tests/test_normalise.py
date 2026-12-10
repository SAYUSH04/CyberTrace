import pytest

from app.ingestion.normalise import NormalisationError, normalise_alert
from app.schemas import AlertIn


def make(**kw) -> AlertIn:
    base = dict(alert_id=" A1 ", source="siem", rule_name="r", description="d",
                timestamp="2026-12-01T07:45:30+05:30", user=" user01 ", host="", source_ip=" 203.0.113.10 ")
    base.update(kw)
    return AlertIn(**base)


def test_strips_converts_to_utc_and_keeps_original():
    alert = normalise_alert(make())
    assert alert.alert_id == "A1"
    assert alert.user == "user01"
    assert alert.host is None  # empty means unknown, not ""
    assert alert.source_ip == "203.0.113.10"
    assert alert.timestamp.isoformat() == "2026-12-01T02:15:30+00:00"
    assert alert.raw["original_timestamp"] == "2026-12-01T07:45:30+05:30"
    assert alert.raw["original"]["user"] == " user01 "


def test_existing_raw_is_kept():
    alert = normalise_alert(make(raw={"rule_id": "X"}))
    assert alert.raw["rule_id"] == "X"


def test_invalid_ip_is_rejected():
    with pytest.raises(NormalisationError):
        normalise_alert(make(source_ip="999.1.1.1"))
