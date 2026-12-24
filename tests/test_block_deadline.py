"""The three hours before an automatic block run from a line's arrival, in every time zone."""
from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
import subprocess
import time
from datetime import timedelta
from pathlib import Path

import pytest
from fake_clock import FakeClock
from test_home_devices import _Respond
from test_router_log_feed import run  # noqa: F401 (a fixture)

from daemon.db import Database
from daemon.detection import BruteForceDetector, DeauthDetector, DNSRebindDetector
from daemon.models import EventType, LogEvent, Severity, ThreatEvent, ThreatStatus
from daemon.notifications import format_threat_message
from daemon.router_logs import RouterLogIntake

IP = "45.227.253.13"
FAILED = f"HTTPD: [LOGIN][https][Web] failed ({IP})"
needs_time_zones = pytest.mark.skipif(not hasattr(time, "tzset"), reason="the time zone cannot be set here")


@pytest.fixture
def zone(monkeypatch):
    def set_zone(name):
        monkeypatch.setenv("TZ", name)
        time.tzset()

    yield set_zone
    monkeypatch.undo()
    if hasattr(time, "tzset"):
        time.tzset()


@needs_time_zones
@pytest.mark.parametrize("from_aegissiem", [True, False])
@pytest.mark.parametrize("name, start", [
    ("America/Los_Angeles", (2026, 12, 24, 20)),
    ("America/New_York", (2026, 12, 24, 20)),
    ("UTC", (2026, 12, 24, 20)),
    ("Europe/Berlin", (2026, 12, 24, 20)),
    ("Asia/Kolkata", (2026, 12, 24, 20)),
    ("Pacific/Auckland", (2026, 12, 24, 20)),
    ("America/New_York", (2026, 3, 8, 6, 30)),  # the clock goes from 2:00 to 3:00 half an hour later
    ("America/New_York", (2026, 11, 1, 5, 30)),  # and from 2:00 back to 1:00
    ("Europe/Berlin", (2026, 3, 29, 0, 30)),
    ("Europe/Berlin", (2026, 10, 25, 0, 30)),
    ("America/New_York", (2027, 1, 1, 4, 30)),  # New Year's Eve
])
def test_the_block_comes_three_hours_after_the_alert(run, monkeypatch, zone, name, start, from_aegissiem):  # noqa: F811
    zone(name)
    clock = FakeClock(monkeypatch, *start)

    async def scenario(w):
        respond = _Respond(w, monkeypatch)
        lines = []
        for _ in range(5):
            lines.append(clock.line(FAILED))
            clock.advance(seconds=1)
        if from_aegissiem:
            await w.feed(lines)
        else:
            w.direct(*lines)
        for step in ({}, {"minutes": 1}, {"hours": 1}, {"hours": 1, "minutes": 58}):  # up to 2:59
            clock.advance(**step)
            await respond.settle()
            assert respond.router == []
        clock.advance(minutes=2)
        await respond.settle()
        assert respond.router == [IP]

    run(scenario)


@pytest.mark.parametrize("from_aegissiem", [True, False])
@pytest.mark.parametrize("off_by", [{"hours": -5}, {"hours": 5}, {"days": -200}, {"days": 100}])
def test_a_wrong_time_in_the_lines_does_not_change_the_delay(run, monkeypatch, off_by, from_aegissiem):  # noqa: F811
    clock = FakeClock(monkeypatch, 2026, 8, 1, 12)

    async def scenario(w):
        written = clock.utc.astimezone() + timedelta(**off_by)
        lines = [f"{written + timedelta(seconds=s):%b %d %H:%M:%S} {FAILED}" for s in range(5)]
        if from_aegissiem:
            await w.feed(lines)
        else:
            w.direct(*lines)
        await asyncio.sleep(0)
        [threat] = w.threats
        assert threat.auto_block_at == clock.naive_utc + timedelta(hours=3)
        assert f"{threat.timestamp:%b %d %H:%M:%S}" == lines[4][:15]  # the line's own time is still shown

    run(scenario)


def test_an_attacker_who_signs_in_after_failures_is_still_blocked_at_once(run, monkeypatch):  # noqa: F811
    clock = FakeClock(monkeypatch, 2026, 8, 1, 12)

    async def scenario(w):
        respond = _Respond(w, monkeypatch)
        w.direct(*[clock.line(FAILED)] * 3, clock.line(FAILED.replace("failed", "successful")))
        await respond.settle()
        assert respond.router == [IP]

    run(scenario)


# ── How far back the rules look ─────────────────────────────────────


def _raised(detector, kind, arrivals, message="", ip=IP, mac="AA:BB:CC:DD:EE:FF"):
    """How many alerts lines raise that arrive at these times, and all say the same time."""
    written = arrivals[0]
    events = [LogEvent(timestamp=written, received_at=at, source="x", message=message, event_type=kind,
                       source_ip=ip, mac_address=mac) for at in arrivals]
    return sum(detector.process(event) is not None for event in events)


def test_the_rules_count_by_arrival(monkeypatch):
    start = FakeClock(monkeypatch, 2026, 8, 1, 12).naive_utc
    quick = [start + timedelta(minutes=m) for m in range(5)]
    slow = [start + timedelta(minutes=20 * m) for m in range(5)]
    assert _raised(BruteForceDetector(), EventType.LOGIN_FAIL, quick) == 1
    assert _raised(BruteForceDetector(), EventType.LOGIN_FAIL, slow) == 0
    assert _raised(DeauthDetector(), EventType.DEAUTH, [start + timedelta(seconds=s) for s in range(20)]) == 1
    assert _raised(DeauthDetector(), EventType.DEAUTH, [start + timedelta(seconds=9 * s) for s in range(20)]) == 0


def test_dns_rebind_is_reported_once_a_day_for_each_name(monkeypatch):
    start = FakeClock(monkeypatch, 2026, 8, 1, 12).naive_utc
    detector = DNSRebindDetector()

    def raised(name, *hours):
        return _raised(detector, EventType.DNS_REBIND, [start + timedelta(hours=h) for h in hours],
                       f"possible DNS-rebind attack detected: {name}")

    assert raised("nas.example", *[h / 10 for h in range(10)]) == 1
    assert raised("tv.example", 1, 2) == 1
    assert raised("nas.example", 23.9) == 0
    assert raised("nas.example", 24.1, 25) == 1


def test_an_alert_saved_late_from_the_second_report_still_gives_three_hours(run, monkeypatch):  # noqa: F811
    clock = FakeClock(monkeypatch, 2026, 8, 1, 12)

    async def scenario(w):
        record = w.pipeline.handle_threat

        async def fail(threat):
            raise RuntimeError("disk full")

        lines = [clock.line(FAILED)] * 5
        w.pipeline.handle_threat = fail
        await w.feed(lines)
        await asyncio.sleep(0)
        w.pipeline.handle_threat = record
        clock.advance(hours=5)
        w.direct(*lines)
        await asyncio.sleep(0)
        [threat] = w.db.get_threats()
        assert (threat.router_name, threat.auto_block_at) == ("Home router", clock.naive_utc + timedelta(hours=3))

    run(scenario)


REBIND_SPELLINGS = [
    "dnsmasq[12]: possible DNS-rebind attack detected: nas.example",
    "dnsmasq[12]: possible DNS rebind attack detected: NAS.example.",
    "dnsmasq[34]: DNS rebind attack: nas.example",
]


@pytest.mark.parametrize("from_aegissiem", [[False] * 3, [True] * 3, [True, False, True]])
def test_every_spelling_of_a_dns_rebind_line_counts_for_the_same_name(run, monkeypatch, from_aegissiem):  # noqa: F811
    clock = FakeClock(monkeypatch, 2026, 8, 1, 12)

    async def scenario(w):
        for number, (text, feed) in enumerate(zip(REBIND_SPELLINGS, from_aegissiem)):
            for line in (clock.line(text), clock.line(text.replace("nas", "tv").replace("NAS", "tv"))):
                if feed:
                    await w.feed([line], batch_id=f"{number}{line}")
                else:
                    w.direct(line)
                clock.advance(minutes=1)
        await asyncio.sleep(0)
        assert sorted(t.raw_log.split()[-1].rstrip(".").lower() for t in w.threats) == ["nas.example", "tv.example"]

    run(scenario)


def test_the_names_that_are_remembered_are_limited(monkeypatch):
    start = FakeClock(monkeypatch, 2026, 8, 1, 12).naive_utc
    detector = DNSRebindDetector()
    for n in range(1500):
        _raised(detector, EventType.DNS_REBIND, [start], f"possible DNS-rebind attack detected: {n}.example")
    assert len(detector._seen) == 1000


def test_dns_rebind_seen_by_both_sources_on_different_lines_is_reported_once(run, monkeypatch):  # noqa: F811
    clock = FakeClock(monkeypatch, 2026, 8, 1, 12)

    async def scenario(w):
        lines = []
        for _ in range(10):
            lines.append(clock.line("dnsmasq[12]: possible DNS-rebind attack detected: nas.example"))
            clock.advance(minutes=5)
        w.direct(*lines[1:])  # the first datagram was lost
        await w.feed(lines)
        assert [t.threat_type for t in w.threats] == ["dns_rebind"]

    run(scenario)


# ── Alerts from before the update ───────────────────────────────────


def _older_database(path: Path, *threats) -> list[int]:
    db = Database(path)
    ids = [db.insert_threat(t) for t in threats]
    db.conn.execute("PRAGMA user_version = 0")
    db.close()
    return ids


def test_open_alerts_from_before_the_update_get_three_hours_once(tmp_path, monkeypatch):
    clock = FakeClock(monkeypatch, 2026, 12, 24, 20)

    def old(hours, status=ThreatStatus.open):
        deadline = None if hours is None else clock.naive_utc + timedelta(hours=hours)
        return ThreatEvent(timestamp=clock.naive_utc, threat_type="brute_force_burst", source_ip=IP,
                           severity=Severity.HIGH, status=status, auto_block_at=deadline)

    path = tmp_path / "old.db"
    ids = _older_database(path, old(-2), old(-900), old(9), old(None), old(-2, ThreatStatus.blocked))

    db = Database(path)
    assert db.get_open_threats_past_deadline() == []
    notice = clock.naive_utc + timedelta(hours=3)
    assert [db.get_threat(i).auto_block_at for i in ids] == [
        notice, notice, notice, None, clock.naive_utc - timedelta(hours=2)
    ]
    db.close()

    clock.advance(hours=3, minutes=1)  # a restart does not start the three hours again
    db = Database(path)
    assert [t.id for t in db.get_open_threats_past_deadline()] == ids[:3]
    db.close()


def test_the_adjustment_is_made_again_if_it_was_interrupted(tmp_path, monkeypatch):
    clock = FakeClock(monkeypatch, 2026, 12, 24, 20)
    path = tmp_path / "old.db"
    [threat] = _older_database(path, ThreatEvent(timestamp=clock.naive_utc, auto_block_at=clock.naive_utc))
    other = sqlite3.connect(path)
    other.execute("CREATE TRIGGER fail BEFORE UPDATE ON threats BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    other.commit()
    with pytest.raises(sqlite3.Error):
        Database(path)
    other.execute("DROP TRIGGER fail")
    other.commit()
    other.close()
    db = Database(path)
    assert db.get_threat(threat).auto_block_at == clock.naive_utc + timedelta(hours=3)
    db.close()


# ── What is shown ───────────────────────────────────────────────────


@needs_time_zones
def test_times_shown_to_people_match_their_clock(run, monkeypatch, zone):  # noqa: F811
    zone("America/New_York")
    clock = FakeClock(monkeypatch, 2026, 12, 24, 20)

    async def scenario(w):
        w.direct(*[clock.line(FAILED)] * 5)
        await asyncio.sleep(0)
        assert "Auto-block at: 2026-12-24 18:00 EST" in format_threat_message(w.threats[0])
        assert w.db.get_profile_by_ip(IP).last_seen == clock.naive_utc  # like every other profile time

    run(scenario)


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")
@pytest.mark.parametrize("stored, shown", [
    ("2026-12-24T19:00:00", "1h ago"), ("2026-12-24T19:00:00.123456", "59m ago"),
    ("2026-12-24T19:00:00+00:00", "1h ago"), ("2026-12-24T19:00:00Z", "1h ago"), ("2026-12-24T14:00:00-05:00", "1h ago"),
])
def test_the_dashboard_reads_stored_times_as_utc(stored, shown):
    source = (Path(__file__).parents[1] / "dashboard" / "app.js").read_text(encoding="utf-8")
    function = "function timeAgo" + source.split("function timeAgo")[1].split("\n}\n")[0] + "\n}\n"
    script = f"Date.now = () => Date.UTC(2026, 11, 24, 20);{function}console.log(timeAgo({json.dumps(stored)}))"
    result = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True, timeout=20,
                            env={"PATH": str(Path(shutil.which("node")).parent), "TZ": "America/New_York"})
    assert result.stdout.strip() == shown


def test_status_says_that_lines_arrive_when_the_daemons_own_input_is_off():
    intake = RouterLogIntake("off")
    assert intake.status()["receiving"] is False
    intake.record("aegissiem", readable=False)
    assert intake.status()["receiving"] is False
    intake.record("aegissiem", readable=True)
    status = intake.status()
    assert (status["receiving"], status["last_received_from"], status["source"]) == (True, "aegissiem", "off")
