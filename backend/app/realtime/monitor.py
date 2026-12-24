"""The live monitor: every MONITOR_INTERVAL_SECONDS, read each source and open cases for new alerts.

Off by default (MONITOR_ENABLED=false) so tests and scenario demos are unaffected.
A source that is not running (lab down, no Wazuh) is skipped quietly and shown as
"unavailable" in the status; it is tried again next round.
"""

import logging
import threading
import time
from datetime import UTC, datetime

from ..config import settings
from ..db import repository as repo
from ..host import collect as host
from ..origin import HOST_SOURCE
from ..schemas import CaseStatus, Severity
from . import bus
from .sources import SOURCES, Source, open_new_cases

log = logging.getLogger(__name__)
SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.UNKNOWN, Severity.LOW, Severity.INFO]


class Monitor:
    def __init__(self, db, worker, sources: list[Source] | None = None, interval: float | None = None):
        self._db = db
        self._worker = worker
        self._sources = sources if sources is not None else SOURCES
        self.interval = interval if interval is not None else settings.monitor_interval_seconds
        self._names = {s.name for s in self._sources}
        self._started: list[float] = []  # when the monitor started each analysis of the last hour
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._since: datetime | None = None
        self.status: dict = {"running": False, "rounds": 0, "cases_opened": 0, "last_round_at": None,
                             "waiting_for_quota": 0, "sources": {}}

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._since = datetime.now(UTC)
        self._thread = threading.Thread(target=self._loop, name="monitor", daemon=True)
        self._thread.start()
        self.status["running"] = True
        bus.publish("monitor", running=True)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=self.interval + 5)
        self.status["running"] = False
        bus.publish("monitor", running=False)

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.run_once()
            self._stop.wait(self.interval)

    def _analyse_waiting(self) -> None:
        """Start the agent on live cases that have no report yet, most severe first, within the hourly limit.
        This also picks up cases that were waiting when the backend was last stopped."""
        now = time.monotonic()
        self._started = [t for t in self._started if now - t < 3600]
        for session in self._db.session():
            waiting = [c for c in repo.list_cases(session)
                       if c.log_source in self._names and c.case_id not in self._worker.queued
                       and (c.status == CaseStatus.RECEIVED
                            or c.status == CaseStatus.NEEDS_REVIEW and c.agent_result is None)]
        waiting.sort(key=lambda c: (SEVERITY_ORDER.index(c.alert.severity), c.created_at))
        room = max(0, settings.monitor_max_analyses_per_hour - len(self._started))
        for case in waiting[:room]:
            self._started.append(now)
            self._worker.submit(case.case_id)
        self.status["waiting_for_quota"] = len(waiting[room:])

    def run_once(self) -> list[str]:
        opened: list[str] = []
        for source in self._sources:
            info = {"checked_at": datetime.now(UTC).isoformat()}
            started = time.monotonic()
            try:
                for session in self._db.session():
                    events, alerts = source.check(session)
            except Exception as exc:  # lab or Wazuh not running: not an error of the monitor
                info.update(available=False, error=f"{type(exc).__name__}: {exc}"[:300])
                self.status["sources"][source.name] = info
                continue
            if source.name == HOST_SOURCE and host.unavailable():
                info["unreadable"] = host.unavailable()
            if events != self.status["sources"].get(source.name, {}).get("events"):
                bus.publish("events", source=source.name)
            if self._since:  # found in older logs, so it says nothing about how fast CyberTrace detects
                for a in alerts:
                    if a.timestamp < self._since:
                        a.raw["before_monitoring"] = True
            try:
                for session in self._db.session():
                    new, _ = open_new_cases(session, alerts, source.name)
            except Exception as exc:
                log.exception("monitor could not open cases from %s", source.name)
                info.update(available=True, error=f"{type(exc).__name__}: {exc}"[:300])
                self.status["sources"][source.name] = info
                continue
            for case_id in new:
                bus.publish("new_case", case_id=case_id, source=source.name)
            opened += new
            info.update(available=True, events=events, alerts=len(alerts), new_cases=len(new),
                        read_ms=round((time.monotonic() - started) * 1000))
            self.status["sources"][source.name] = info
        self._analyse_waiting()
        self.status["rounds"] += 1
        self.status["cases_opened"] += len(opened)
        self.status["last_round_at"] = datetime.now(UTC).isoformat()
        return opened
