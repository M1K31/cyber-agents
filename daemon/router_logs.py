"""Where router logs come from, what has arrived, and which lines were already seen.

Lines can arrive directly (a log file or UDP) and from AegisSIEM through the Hub.
Someone who uses both gets most security events twice, so each is counted once.
"""

from __future__ import annotations

import logging
import time
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

from .models import EventType, LogEvent, ThreatEvent
from .syslog_parser import dns_rebind_name

logger = logging.getLogger(__name__)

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
MAX_REMEMBERED_THREATS = 1_000

# Sources can notice one attack on different lines, for example when one of them
# missed a line. Seconds by which those lines may be apart, from how long the
# detectors look back. Other threats show in a single line, the same for all.
SAME_ATTACK_SECONDS = {"deauth_flood": 60, "brute_force_burst": 3600, "brute_force_slow": 86_400, "dns_rebind": 86_400}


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
        # False when the system refused to watch the log file
        self.watching = True
        # line -> (time of the last copy, copies from each source), least recent first
        self._lines: OrderedDict[tuple, tuple[float, Counter]] = OrderedDict()
        # batch -> positions of the lines still to process
        self._batches: OrderedDict[str, list[int]] = OrderedDict()
        # (threat type and target, the threat as first reported, sources that reported it)
        self._threats: deque[tuple[tuple, ThreatEvent, set[str]]] = deque(maxlen=MAX_REMEMBERED_THREATS)
        # Alerts whose response has not finished, by id(): whether another source reported them too
        self._pending: dict[int, bool] = {}

    def record(self, source: str, *, readable: bool) -> None:
        """Note that a line arrived from ``source``."""
        if not readable:
            self._unreadable += 1
            return
        self._received += 1
        self._last_received_at = datetime.now(timezone.utc)
        self._last_received_from = source

    def is_new(self, event: LogEvent, source: str) -> bool:
        """False when ``event`` is another source's copy of a line already counted.

        Equal lines from one source are separate events, such as several login
        attempts in the same second. So a copy is new only if its source has now
        sent this line more often than every other source.
        """
        if event.event_type == EventType.OTHER:
            return True  # AegisSIEM sends security events only
        now = self._clock()
        key = self._line_key(event)
        last_copy, copies = self._lines.pop(key, (now, Counter()))
        if last_copy < now - DUPLICATE_WINDOW_SECONDS:
            copies = Counter()
        already_counted = max(copies.values(), default=0)
        copies[source] += 1
        self._lines[key] = (now, copies)
        while len(self._lines) > MAX_REMEMBERED_LINES or (
            next(iter(self._lines.values()))[0] < now - DUPLICATE_WINDOW_SECONDS
        ):
            self._lines.popitem(last=False)
        return copies[source] > already_counted

    def forget(self, event: LogEvent, source: str) -> None:
        """Take back ``is_new`` for a line that could not be stored and may come again."""
        if remembered := self._lines.get(self._line_key(event)):
            remembered[1][source] -= 1

    @staticmethod
    def _line_key(event: LogEvent) -> tuple:
        # Without the router's name, which only one of the copies may carry.
        return event.timestamp, event.source, event.message

    def earlier_report(self, event: LogEvent, threat: ThreatEvent, source: str) -> Optional[ThreatEvent]:
        """The threat that another source already reported for the attack in ``threat``, if any.

        ``event`` is the line that revealed ``threat``.
        """
        attack = self._attack_key(event, threat)
        allowed = SAME_ATTACK_SECONDS.get(threat.threat_type, 0)
        for known_attack, known, sources in self._threats:
            apart = abs((threat.timestamp - known.timestamp).total_seconds())
            if known_attack == attack and source not in sources and apart <= allowed:
                sources.add(source)
                return known
        self.remember_report(event, threat, source)
        return None

    def remember_report(self, event: LogEvent, threat: ThreatEvent, source: str) -> None:
        """Remember an alert, so that another source's report of the same attack finds it."""
        self._threats.append((self._attack_key(event, threat), threat, {source}))

    async def respond(self, threat: ThreatEvent, handle: Callable[[ThreatEvent], Awaitable[None]]) -> None:
        """Run ``handle``, which stores ``threat`` first.

        If it cannot be stored, but another source reported the attack in the
        meantime, that report gets its own attempt.
        """
        try:
            await handle(threat)
        except Exception:
            if threat.id is not None or not self._pending[id(threat)]:
                raise
            logger.exception("Could not store an alert; trying again for the second report")
            await handle(threat)
        finally:
            del self._pending[id(threat)]

    def expect(self, threat: ThreatEvent) -> None:
        """Call this before ``respond`` is scheduled, which happens a moment later."""
        self._pending[id(threat)] = False

    def correct_pending(self, threat: ThreatEvent, details: dict) -> bool:
        """Change an alert that is about to be stored. False when it is not."""
        if id(threat) not in self._pending:
            return False
        for name, value in details.items():
            setattr(threat, name, value)
        self._pending[id(threat)] = True
        return True

    @staticmethod
    def _attack_key(event: LogEvent, threat: ThreatEvent) -> tuple:
        target = event.source_ip or event.mac_address or dns_rebind_name(event.message)
        return threat.threat_type, target

    def unfinished_lines(self, batch_id: str, count: int) -> list[int]:
        """Positions of the lines to process in a batch of ``count`` lines.

        That is all of them the first time. The Hub retries deliveries, so a batch
        can come again: then it is only the lines that failed, usually none.
        """
        if batch_id not in self._batches:
            self._batches[batch_id] = list(range(count))
            if len(self._batches) > MAX_REMEMBERED_BATCHES:
                self._batches.popitem(last=False)
        return [position for position in self._batches[batch_id] if position < count]

    def finish_batch(self, batch_id: str, failed: list[int]) -> None:
        """Remember which lines of a batch still have to be processed."""
        self._batches[batch_id] = failed

    def status(self) -> dict[str, Any]:
        """What the API reports. Times are in UTC and say so."""
        last = self._last_received_at
        return {
            "source": self.source,
            "path": self.path,
            "port": self.port,
            "available": self.watching and (Path(self.path).is_file() if self.path else self.source == "udp"),
            "since": self._since.isoformat(),
            # source, path, port and available describe the daemon's own input only
            "receiving": last is not None,
            "last_received_at": last.isoformat() if last else None,
            "last_received_from": self._last_received_from,
            "lines_received": self._received,
            "unreadable_lines": self._unreadable,
        }
