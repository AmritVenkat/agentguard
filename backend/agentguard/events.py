"""Thread-safe event bus feeding the SSE stream. The firewall and agent emit
from worker threads; SSE subscribers consume on the asyncio loop."""
from __future__ import annotations

import asyncio
import json
import threading


def _jsonable(e: dict) -> dict:
    return json.loads(json.dumps(e, default=str))


class EventBus:
    def __init__(self, max_history: int = 2000):
        self._lock = threading.Lock()
        self._history: list[dict] = []
        self._seq = 0
        self._subs: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []
        self.max_history = max_history

    def emit(self, event: dict) -> None:
        with self._lock:
            self._seq += 1
            ev = _jsonable({**event, "seq": self._seq})
            self._history.append(ev)
            if len(self._history) > self.max_history:
                self._history = self._history[-self.max_history:]
            subs = list(self._subs)
        for loop, q in subs:
            try:
                loop.call_soon_threadsafe(q.put_nowait, ev)
            except RuntimeError:  # loop closed
                pass

    def history(self, since: int = 0) -> list[dict]:
        with self._lock:
            return [e for e in self._history if e["seq"] > since]

    def clear(self) -> None:
        with self._lock:
            self._history = []

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        with self._lock:
            self._subs.append((asyncio.get_running_loop(), q))
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._subs = [(l, s) for l, s in self._subs if s is not q]
