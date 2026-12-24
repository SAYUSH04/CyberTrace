"""One check of this computer: read what is new and remember where to continue."""

import platform
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ..config import settings
from ..schemas import NormalisedEvent
from . import linux, windows

OVERLAP = timedelta(seconds=5)  # events can be written slightly late; the store ignores repeats


@dataclass
class _State:
    windows_since: dict[str, datetime] = field(default_factory=dict)
    linux_since: datetime | None = None
    last_read: float = 0.0
    unavailable: dict[str, str] = field(default_factory=dict)


_state = _State()
_lock = threading.Lock()


class HostMonitorOff(RuntimeError):
    pass


def systems() -> list[str]:
    mode = settings.host_monitor
    if mode == "off":
        return []
    if mode != "auto":
        return [mode]
    return [name for name, here in (("windows", windows.powershell() is not None),
                                    ("linux", platform.system() == "Linux")) if here]


def unavailable() -> dict[str, str]:
    """Logs that the last check could not read, and why."""
    return dict(_state.unavailable)


def reset() -> None:
    global _state
    _state = _State()


def read_new() -> list[tuple[str, NormalisedEvent]]:
    """New (uid, event) pairs; empty when the last check was less than HOST_INTERVAL_SECONDS ago."""
    wanted = systems()
    if not wanted:
        raise HostMonitorOff("not turned on; set HOST_MONITOR=auto in .env (docs/REAL_DATA.md)")
    with _lock:
        if time.monotonic() - _state.last_read < settings.host_interval_seconds and _state.last_read:
            return []
        start = datetime.now(UTC) - timedelta(hours=settings.host_lookback_hours)
        events, problems = [], {}
        if "windows" in wanted:
            since = {q: _state.windows_since.get(q, start) for q in windows.QUERIES}
            try:
                found, bad, seen = windows.read(since)
                _state.windows_since = {q: max(since[q], t - OVERLAP) for q, t in seen.items()}
                events += found
                problems |= bad
            except (RuntimeError, OSError) as exc:
                problems["Windows event logs"] = str(exc)[:200]
        if "linux" in wanted:
            try:
                found, bad = linux.read(_state.linux_since or start)
                if found:
                    _state.linux_since = max(e.timestamp for _, e in found) - OVERLAP
                events += found
                problems |= bad
            except (RuntimeError, OSError) as exc:
                problems["Linux sign-in log"] = str(exc)[:200]
        _state.unavailable = problems
        _state.last_read = time.monotonic()
        return events
