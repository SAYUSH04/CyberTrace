"""Runs case analysis in the background (one at a time, in order).

One worker thread keeps LLM calls in order and within API quotas. Each job opens
its own database session. A case waiting here is RECEIVED; the dashboard sees it
move to ANALYSING and NEEDS_REVIEW live through the bus.
"""

import logging
import threading
from concurrent.futures import Future, ThreadPoolExecutor

from ..db import repository as repo
from ..orchestrator.pipeline import analyse_case

log = logging.getLogger(__name__)


class AnalysisWorker:
    def __init__(self, db, llm_for_case):
        self._db = db
        self._llm_for_case = llm_for_case
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="analysis")
        self._lock = threading.Lock()
        self.queued: set[str] = set()

    def submit(self, case_id: str) -> Future:
        with self._lock:
            self.queued.add(case_id)
        return self._pool.submit(self._run, case_id)

    def _run(self, case_id: str) -> None:
        try:
            for session in self._db.session():
                analyse_case(session, repo.get_case(session, case_id), self._llm_for_case)
        except Exception:  # analyse_case already marks the case FAILED for expected errors
            log.exception("background analysis of %s crashed", case_id)
        finally:
            with self._lock:
                self.queued.discard(case_id)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
