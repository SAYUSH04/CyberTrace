"""Read-only log search.

Returns a SearchResult that always says whether the search worked, found
nothing, or failed. A failed search must never be read as "nothing found"
(design principle 5: a failed lookup is not a clean lookup).
"""

from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, Field

from ..scenarios import load_scenario
from ..schemas import AlertIn, NormalisedEvent

LOOKBACK = timedelta(hours=24)  # long enough to see the user's normal behaviour
LOOKAHEAD = timedelta(hours=1)


class SearchStatus(str, Enum):
    OK = "ok"  # search worked and found events
    EMPTY = "empty"  # search worked and found nothing
    ERROR = "error"  # search failed: we do NOT know what is in the logs


class SearchQuery(BaseModel):
    users: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    start: datetime
    end: datetime

    @classmethod
    def for_alert(cls, alert: AlertIn) -> "SearchQuery":
        return cls(
            users=[alert.user] if alert.user else [],
            hosts=[alert.host] if alert.host else [],
            ips=[alert.source_ip] if alert.source_ip else [],
            start=alert.timestamp - LOOKBACK,
            end=alert.timestamp + LOOKAHEAD,
        )


class SearchResult(BaseModel):
    status: SearchStatus
    source: str
    query: SearchQuery
    events: list[NormalisedEvent] = Field(default_factory=list)
    error: str | None = None
    retrieved_at: datetime
    # Sources that could not be searched while others worked: their events are UNKNOWN, not absent.
    unavailable_sources: dict[str, str] = Field(default_factory=dict)


def _matches(event: NormalisedEvent, q: SearchQuery) -> bool:
    if not (q.start <= event.timestamp <= q.end):
        return False
    return (
        (event.principal is not None and event.principal in q.users)
        or (event.asset_id is not None and event.asset_id in q.hosts)
        or (event.source_ip is not None and event.source_ip in q.ips)
    )


def search_lab_logs(query: SearchQuery) -> SearchResult:
    """Day 14: search the Docker lab server's real /var/log/auth.log."""
    from ..lab.authlog import lab_events  # imported here: the lab is optional

    retrieved_at = datetime.now(UTC)
    try:
        events = lab_events()
    except Exception as exc:  # lab down, Docker missing...
        return SearchResult(status=SearchStatus.ERROR, source="lab:auth.log", query=query,
                            error=f"{type(exc).__name__}: {exc}", retrieved_at=retrieved_at)
    found = sorted((e for e in events if _matches(e, query)), key=lambda e: e.timestamp)
    return SearchResult(status=SearchStatus.OK if found else SearchStatus.EMPTY, source="lab:auth.log",
                        query=query, events=found, retrieved_at=retrieved_at)


def search_wazuh(query: SearchQuery) -> SearchResult:
    """Day 17: the Wazuh SIEM's alerts as log events."""
    from ..integrations.wazuh import wazuh_events

    retrieved_at = datetime.now(UTC)
    try:
        events = wazuh_events()
    except Exception as exc:
        return SearchResult(status=SearchStatus.ERROR, source="wazuh", query=query,
                            error=f"{type(exc).__name__}: {exc}", retrieved_at=retrieved_at)
    found = sorted((e for e in events if _matches(e, query)), key=lambda e: e.timestamp)
    return SearchResult(status=SearchStatus.OK if found else SearchStatus.EMPTY, source="wazuh",
                        query=query, events=found, retrieved_at=retrieved_at)


def search_logs(log_source: str, query: SearchQuery) -> SearchResult:
    """The lab's real logs for "lab", Wazuh's alerts for "wazuh", otherwise the scenario's logs.json."""
    from ..integrations.wazuh import WAZUH_SOURCE
    from ..lab import LAB_SOURCE

    if log_source == LAB_SOURCE:
        return search_lab_logs(query)
    if log_source == WAZUH_SOURCE:
        return search_wazuh(query)
    return search_scenario_logs(log_source, query)


def search_scenario_logs(scenario: str, query: SearchQuery, base: Path | None = None) -> SearchResult:
    """Search logs.json of a scenario folder (the MVP's simulated SIEM)."""
    retrieved_at = datetime.now(UTC)
    source = f"scenario:{scenario}"
    try:
        loaded = load_scenario(scenario, base)
    except Exception as exc:  # missing folder, bad JSON, schema error...
        return SearchResult(status=SearchStatus.ERROR, source=source, query=query,
                            error=f"{type(exc).__name__}: {exc}", retrieved_at=retrieved_at)
    found = sorted((e for e in loaded.logs if _matches(e, query)), key=lambda e: e.timestamp)
    return SearchResult(status=SearchStatus.OK if found else SearchStatus.EMPTY, source=source,
                        query=query, events=found, retrieved_at=retrieved_at,
                        unavailable_sources=loaded.unavailable_sources)
