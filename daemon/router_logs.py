"""Where router logs come from, what has arrived, and which lines were already seen.

Lines can arrive directly (a log file or UDP) and from AegisSIEM through the Hub.
Someone who uses both gets most security events twice, so each is counted once.
"""

from __future__ import annotations

import time
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .models import EventType, LogEvent

ROUTER_LOG_EVENT = "siem.router_log"
FEED_SOURCE = "aegissiem"

# Limits of one ROUTER_LOG_EVENT, agreed with AegisSIEM.
MAX_BATCH_LINES = 50
MAX_LINE_LENGTH = 1000
MAX_NAME_LENGTH = 200

# How long the second copy of a line may lag behind the first.
DUPLICATE_WINDOW_SECONDS = 3600
MAX_REMEMBERED_LINES = 20_000
MAX_REMEMBERED_BATCHES = 5_000


def read_batch(data: Any) -> tuple[str, list[tuple[str, str]]]:
    """Return ``(batch_id, [(line, router name or ""), ...])`` from an event's data.

    Raises:
        ValueError: The data does not have the agreed shape. The message says what
            is wrong without repeating the content.
    """
    if not isinstance(data, dict):
        raise ValueError("data must be an object")
    batch_id = data.get("batch_id")
    if not isinstance(batch_id, str) or not 1 <= len(batch_id) <= MAX_NAME_LENGTH:
        raise ValueError(f"batch_id must be text of 1 to {MAX_NAME_LENGTH} characters")
    items = data.get("lines")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BATCH_LINES:
        raise ValueError(f"lines must be a list of 1 to {MAX_BATCH_LINES} items")

    lines = []
    for item in items:
        line = item.get("line") if isinstance(item, dict) else None
        router = item.get("router") if isinstance(item, dict) else None
        if not isinstance(line, str) or not isinstance(router, str):
            raise ValueError("each item in lines must have a line and a router, both text")
        if len(line) > MAX_LINE_LENGTH:
            raise ValueError(f"a line must be at most {MAX_LINE_LENGTH} characters")
        lines.append((line, "" if router == "unknown" else router[:MAX_NAME_LENGTH]))
    return batch_id, lines


class RouterLogIntake:
    """Keeps count of incoming router log lines. Use it on the event-loop thread only."""

    def __init__(
        self,
        source: str,
        *,
        path: Optional[str] = None,
        port: Optional[int] = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        """``source`` is the direct source from the settings: "file", "udp", or "off"."""
        self.source = source
        self.path = path
        self.port = port
        self._clock = clock
        self._since = datetime.now(timezone.utc)
        self._last_received_at: Optional[datetime] = None
        self._last_received_from: Optional[str] = None
        self._received = 0
        self._unreadable = 0
        # line -> [time of the last copy, copies from each source], least recent first
        self._lines: OrderedDict[tuple, tuple[float, Counter]] = OrderedDict()
        self._batches: OrderedDict[str, None] = OrderedDict()

    def record(self, source: str, *, readable: bool) -> None:
        """Note that a line arrived from ``source``."""
        if not readable:
            self._unreadable += 1
            return
        self._received += 1
        self._last_received_at = datetime.now(timezone.utc)
        self._last_received_from = source

    def is_new(self, event: LogEvent, source: str, threat_type: str = "") -> bool:
        """False when ``event`` is another source's copy of a line already counted.

        With a ``threat_type``, the same for the threat that the line revealed.

        Equal lines from one source are separate events, such as several login
        attempts in the same second. So a copy is new only if its source has now
        sent this line more often than every other source.
        """
        if event.event_type == EventType.OTHER:
            return True  # AegisSIEM sends security events only
        now = self._clock()
        # Without the router's name, which only one of the copies may carry.
        key = (event.timestamp, event.source, event.message, threat_type)
        _, copies = self._lines.pop(key, (now, Counter()))
        already_counted = max(copies.values(), default=0)
        copies[source] += 1
        self._lines[key] = (now, copies)
        while len(self._lines) > MAX_REMEMBERED_LINES or (
            next(iter(self._lines.values()))[0] < now - DUPLICATE_WINDOW_SECONDS
        ):
            self._lines.popitem(last=False)
        return copies[source] > already_counted

    def is_new_batch(self, batch_id: str) -> bool:
        """Remember ``batch_id``; False when it was seen before (the Hub retries deliveries)."""
        if batch_id in self._batches:
            return False
        self._batches[batch_id] = None
        if len(self._batches) > MAX_REMEMBERED_BATCHES:
            self._batches.popitem(last=False)
        return True

    def status(self) -> dict[str, Any]:
        """What the API reports. Times are in UTC and say so."""
        last = self._last_received_at
        return {
            "source": self.source,
            "path": self.path,
            "port": self.port,
            "available": Path(self.path).is_file() if self.path else self.source == "udp",
            "since": self._since.isoformat(),
            "last_received_at": last.isoformat() if last else None,
            "last_received_from": self._last_received_from,
            "lines_received": self._received,
            "unreadable_lines": self._unreadable,
        }
