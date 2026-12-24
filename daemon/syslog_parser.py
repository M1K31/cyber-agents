"""AegisSIEM Daemon - Regex-based ASUS router syslog parser."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Optional

from .addresses import normalize_ip
from .models import EventType, LogEvent

# Routers send at most about 1000 characters. The rest of a longer line is cut off:
# matching a hostile one of 64 KB took seconds, and nothing else runs meanwhile.
MAX_LINE_LENGTH = 2048

# ── Regex patterns ──────────────────────────────────────────────────

_TIME = r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
LINE_RE = re.compile(_TIME + r"(\S+?):\s+(.*)$")
# The same line with the sending device's name after the time.
HOST_LINE_RE = re.compile(_TIME + r"(\S+)\s+(\S+?):\s+(.*)$")
# Syslog sent over the network starts with a priority, such as "<134>".
PRIORITY_RE = re.compile(r"^<\d{1,3}>")

# Older firmware writes "fail" and "success", newer "failed" and "successful".
LOGIN_RE = re.compile(
    r"HTTPD:\s+\[LOGIN\]\[https?\]\[(Web|APP)\]\s+(fail(?:ed)?|captcha error|success(?:ful)?)\s+\((\d+\.\d+\.\d+\.\d+|[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*)\)"
)

DEAUTH_RE = re.compile(
    r"Deauth_ind\s+([0-9A-Fa-f:]{17}),\s+status:\s+(\d+),\s+reason:\s+(.+?)\s+\((\d+)\)"
)

DNS_REBIND_RE = re.compile(r"DNS[- ]rebind", re.IGNORECASE)


def classify_event(message: str) -> tuple[EventType, Optional[str], Optional[str]]:
    """Classify a syslog message and extract IP/MAC if applicable.

    Returns:
        (event_type, source_ip_or_None, mac_address_or_None)
    """
    login_match = LOGIN_RE.search(message)
    if login_match:
        outcome = login_match.group(2).lower()
        ip = normalize_ip(login_match.group(3))
        if outcome.startswith("fail"):
            return EventType.LOGIN_FAIL, ip, None
        elif outcome == "captcha error":
            return EventType.CAPTCHA_ERROR, ip, None
        elif outcome.startswith("success"):
            return EventType.LOGIN_SUCCESS, ip, None

    deauth_match = DEAUTH_RE.search(message)
    if deauth_match:
        mac = deauth_match.group(1)
        return EventType.DEAUTH, None, mac

    if DNS_REBIND_RE.search(message):
        return EventType.DNS_REBIND, None, None

    return EventType.OTHER, None, None


def parse_line(line: str, year: Optional[int] = None) -> Optional[LogEvent]:
    """Parse a single syslog line into a LogEvent.

    Accepts lines as a log file holds them and as a router sends them over the
    network, with a leading priority, the router's name after the time, or both.

    Args:
        line: Raw syslog line.
        year: Year to assume (syslog timestamps lack year). Defaults to current year.

    Returns:
        LogEvent or None if the line doesn't match the expected format.
    """
    line = PRIORITY_RE.sub("", line.strip()).strip()[:MAX_LINE_LENGTH]
    if not line:
        return None

    router = ""
    if m := LINE_RE.match(line):
        ts_str, source, message = m.groups()
    elif m := HOST_LINE_RE.match(line):
        ts_str, router, source, message = m.groups()
    else:
        return None

    if year is None:
        year = datetime.now().year

    try:
        timestamp = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None

    # Login lines usually start with "HTTPD:", which was split off as the source.
    event_type, source_ip, mac_address = classify_event(f"{source}: {message}")

    return LogEvent(
        timestamp=timestamp,
        source=source,
        message=message,
        event_type=event_type,
        source_ip=source_ip,
        mac_address=mac_address,
        raw_line=line,
        router=router,
    )


def parse_file(path: Path | str, year: Optional[int] = None) -> list[LogEvent]:
    """Parse all lines from a syslog file.

    Args:
        path: Path to the syslog file.
        year: Year to assume for timestamps.

    Returns:
        List of parsed LogEvent objects (skips unparseable lines).
    """
    events: list[LogEvent] = []
    with open(path, "r", errors="replace") as f:
        for line in f:
            event = parse_line(line, year=year)
            if event is not None:
                events.append(event)
    return events


def dns_rebind_name(message: str) -> str:
    """The name that a DNS rebind line reports, or the whole message if it names none."""
    match = DNS_REBIND_RE.search(message)
    words = message[match.end():].partition(":")[2].split(maxsplit=1) if match else []
    return words[0].rstrip(".").lower() if words else message
