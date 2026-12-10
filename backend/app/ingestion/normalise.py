"""Clean up an incoming alert without changing what it says.

- strips stray whitespace from text fields
- converts the timestamp to UTC (the original offset is kept in raw)
- rejects an invalid IP address instead of guessing
- keeps the original submitted alert in raw["original"] if raw was empty
"""

import ipaddress
from datetime import UTC

from ..schemas import AlertIn


class NormalisationError(ValueError):
    pass


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None  # an empty string means "not given"


def normalise_alert(alert: AlertIn) -> AlertIn:
    raw = dict(alert.raw) if alert.raw else {"original": alert.model_dump(mode="json", exclude={"raw"})}
    raw.setdefault("original_timestamp", alert.timestamp.isoformat())

    source_ip = _clean(alert.source_ip)
    if source_ip is not None:
        try:
            source_ip = str(ipaddress.ip_address(source_ip))
        except ValueError as exc:
            raise NormalisationError(f"source_ip is not a valid IP address: {alert.source_ip!r}") from exc

    return alert.model_copy(update={
        "alert_id": alert.alert_id.strip(),
        "source": alert.source.strip(),
        "rule_name": alert.rule_name.strip(),
        "description": alert.description.strip(),
        "timestamp": alert.timestamp.astimezone(UTC),
        "user": _clean(alert.user),
        "host": _clean(alert.host),
        "source_ip": source_ip,
        "raw": raw,
    })
