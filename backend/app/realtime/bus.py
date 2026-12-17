"""An in-process publish/subscribe bus for case updates.

Code anywhere (request handlers, the background worker, the monitor thread) calls
publish(); each open dashboard has a subscription (an asyncio queue) that the
/api/stream endpoint turns into Server-Sent Events. Thread-safe: a publish from a
worker thread is handed to each subscriber's event loop.
"""

import asyncio
import itertools
import threading
from datetime import UTC, datetime

_lock = threading.Lock()
_subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []
_seq = itertools.count(1)
MAX_QUEUE = 500  # a dashboard that stops reading is dropped rather than slowing everyone down


def publish(kind: str, **data) -> dict:
    event = {"seq": next(_seq), "type": kind, "at": datetime.now(UTC).isoformat(), **data}
    with _lock:
        subscribers = list(_subscribers)
    for loop, queue in subscribers:
        try:
            loop.call_soon_threadsafe(_offer, queue, event)
        except RuntimeError:  # that loop has closed
            unsubscribe(queue)
    return event


def _offer(queue: asyncio.Queue, event: dict) -> None:
    if queue.qsize() < MAX_QUEUE:
        queue.put_nowait(event)


def subscribe() -> asyncio.Queue:
    queue: asyncio.Queue = asyncio.Queue()
    with _lock:
        _subscribers.append((asyncio.get_running_loop(), queue))
    return queue


def unsubscribe(queue: asyncio.Queue) -> None:
    with _lock:
        _subscribers[:] = [(lp, q) for lp, q in _subscribers if q is not queue]


def subscriber_count() -> int:
    with _lock:
        return len(_subscribers)
