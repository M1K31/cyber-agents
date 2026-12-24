"""A clock that tests set, for everything in the daemon that asks for the date."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import daemon.db
import daemon.detection
import daemon.models
import daemon.syslog_parser


class FakeClock:
    def __init__(self, monkeypatch, *start):
        """``start`` is a date and time in UTC."""
        clock = self
        self.utc = datetime(*start, tzinfo=timezone.utc)

        class Fake(datetime):
            @classmethod
            def now(cls, tz=None):  # without tz: local time, by the TZ setting
                return cls.fromtimestamp(clock.utc.timestamp(), tz)

            @classmethod
            def utcnow(cls):
                return cls.now(timezone.utc).replace(tzinfo=None)

        for module in (daemon.db, daemon.detection, daemon.models, daemon.syslog_parser):
            monkeypatch.setattr(module, "datetime", Fake)

    def advance(self, **kwargs) -> None:
        self.utc += timedelta(**kwargs)

    @property
    def naive_utc(self) -> datetime:
        """As the database stores it."""
        return self.utc.replace(tzinfo=None)

    def line(self, text: str) -> str:
        """A line that a router in this time zone writes now."""
        return f"{self.utc.astimezone():%b %d %H:%M:%S} {text}"
