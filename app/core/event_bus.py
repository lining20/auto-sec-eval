"""线程安全的事件总线，供 SSE 实时推送阶段、日志与指标。"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any

from app.core.models import to_dict


class EventBus:
    def __init__(self, max_events: int = 2000) -> None:
        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._counter = 0

    def publish(self, event_type: str, task_id: str, payload: Any) -> dict[str, Any]:
        with self._condition:
            self._counter += 1
            event = {
                "seq": self._counter,
                "ts": time.time(),
                "type": event_type,
                "task_id": task_id,
                "data": to_dict(payload),
            }
            self._events.append(event)
            self._condition.notify_all()
            return event

    def since(self, task_id: str, seq: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            return [
                event
                for event in self._events
                if event["task_id"] == task_id and event["seq"] > seq
            ]

    def wait(
        self,
        task_id: str,
        seq: int,
        *,
        timeout: float = 0.5,
        stop: threading.Event | None = None,
    ) -> list[dict[str, Any]]:
        """等待新事件；超时或停止时返回当前可见事件。"""
        deadline = time.monotonic() + timeout
        with self._condition:
            while True:
                pending = self.since(task_id, seq)
                if pending:
                    return pending
                if stop is not None and stop.is_set():
                    return []
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._condition.wait(min(remaining, 0.2))


EVENT_BUS = EventBus()
