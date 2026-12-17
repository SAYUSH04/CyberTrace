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
from . import bus
from .sources import SOURCES, Source, open_new_cases

log = logging.getLogger(__name__)


class Monitor:
    def __init__(self, db, worker, sources: list[Source] | None = None, interval: float | None = None):
        self._db = db
        self._worker = worker
        self._sources = sources if sources is not None else SOURCES
        self.interval = interval if interval is not None else settings.monitor_interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.status: dict = {"running": False, "rounds": 0, "cases_opened": 0, "last_round_at": None, "sources": {}}

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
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

    def run_once(self) -> list[str]:
        opened: list[str] = []
        for source in self._sources:
            info = {"checked_at": datetime.now(UTC).isoformat()}
            started = time.monotonic()
            try:
                events, alerts = source.read()
            except Exception as exc:  # lab or Wazuh not running: not an error of the monitor
                info.update(available=False, error=f"{type(exc).__name__}: {exc}"[:300])
                self.status["sources"][source.name] = info
                continue
            try:
                for session in self._db.session():
                    new, _ = open_new_cases(session, alerts, source.name)
            except Exception as exc:
                log.exception("monitor could not open cases from %s", source.name)
                info.update(available=True, error=f"{type(exc).__name__}: {exc}"[:300])
                self.status["sources"][source.name] = info
                continue
            for case_id in new:
                self._worker.submit(case_id)
                bus.publish("new_case", case_id=case_id, source=source.name)
            opened += new
            info.update(available=True, events=events, alerts=len(alerts), new_cases=len(new),
                        read_ms=round((time.monotonic() - started) * 1000))
            self.status["sources"][source.name] = info
        self.status["rounds"] += 1
        self.status["cases_opened"] += len(opened)
        self.status["last_round_at"] = datetime.now(UTC).isoformat()
        return opened
