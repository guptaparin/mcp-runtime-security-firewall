"""In-process event bus. Raw payloads live here in memory only, never on disk."""
from __future__ import annotations

import threading
from collections import deque


class EventBus:
    def __init__(self, keep: int = 500):
        self._events: deque[dict] = deque(maxlen=keep)
        self._lock = threading.Lock()
        self._seq = 0

    def publish(self, event: dict) -> None:
        with self._lock:
            self._seq += 1
            self._events.append({"id": self._seq, **event})

    @property
    def seq(self) -> int:
        with self._lock:
            return self._seq

    def recent(self, after: int = 0) -> list[dict]:
        with self._lock:
            return [e for e in self._events if e["id"] > after]
