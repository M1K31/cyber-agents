"""Failed router sign-ins from the home network raise an alert, and never an automatic block."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta

import pytest
from test_router_log_feed import _line, run  # noqa: F401 (run is a fixture)

from daemon import db, ecosystem_bridge, recon, syslog_parser
from daemon.detection import BruteForceDetector
from daemon.models import AttackerProfile, EventType, LogEvent, Severity, ThreatEvent, ThreatStatus
from daemon.notifications import format_threat_message
from daemon.syslog_parser import parse_line

HOME = ["192.168.1.23", "10.0.0.7", "172.16.0.1", "172.31.255.9", "169.254.3.4", "127.0.0.1",
        "fd12:3456::5", "fe80::1c2:3ff:fe04:5", "::1", "::ffff:192.168.1.23"]
INTERNET = ["45.227.253.13", "172.15.0.1", "172.32.0.1", "192.169.1.1", "100.64.0.1", "2001:4860::8", "::ffff:8.8.8.8"]
NOTE = "Home devices are not blocked automatically"


class _Clock(datetime):
    """A date well after the sample lines, whose time has no year, so that their deadlines have passed."""

    @classmethod
    def now(cls, tz=None):
        return cls(2026, 6, 1, 12, tzinfo=tz)

    @classmethod
    def utcnow(cls):
        return cls.now()


@pytest.fixture(autouse=True)
def _fixed_date(monkeypatch):
    monkeypatch.setattr(syslog_parser, "datetime", _Clock)
    monkeypatch.setattr(db, "datetime", _Clock)


def _sign_ins(kind: str, ip: str) -> list[str]:
    """Router lines that set off one of the three sign-in rules."""
    if kind == "brute_force_slow":  # never five within an hour
        return [_line(ip=ip).replace("03:55", f"{h:02d}:55") for h in range(10)]
    if kind == "brute_force_success":
        return [_line(s, ip=ip) for s in range(3)] + [_line(3, ip=ip).replace("fail", "success")]
    return [_line(s, ip=ip) for s in range(5)]


class _Respond:
    """The real response to threats, with a router that records what it is told to block."""

    def __init__(self, world, monkeypatch):
        self.world, self.router = world, []
        del world.pipeline.handle_threat  # the feed tests only record threats
        world.pipeline.router_host = "192.0.2.1"

        async def block(ip, *args):
            self.router.append(ip)
            return True

        async def no_recon(*args, **kwargs):
            pass

        monkeypatch.setattr("daemon.response.block_ip", block)
        monkeypatch.setattr("daemon.response.run_recon", no_recon)

    async def settle(self):
        """Finish handling the threats, then run the automatic block check once."""
        for _ in range(20):
            await asyncio.sleep(0)
        loop = asyncio.create_task(self.world.pipeline.auto_block_loop())
        for _ in range(50):
            await asyncio.sleep(0)
        assert not loop.done()
        loop.cancel()


@pytest.mark.parametrize("from_aegissiem", [True, False])
@pytest.mark.parametrize("kind, severity", [
    ("brute_force_burst", Severity.HIGH), ("brute_force_slow", Severity.HIGH), ("brute_force_success", Severity.CRITICAL),
])
@pytest.mark.parametrize("ip, home", [(ip, True) for ip in HOME] + [(ip, False) for ip in INTERNET])
def test_only_internet_addresses_are_blocked_automatically(run, monkeypatch, ip, home, kind, severity, from_aegissiem):  # noqa: F811
    async def scenario(w):
        respond = _Respond(w, monkeypatch)
        if from_aegissiem:
            await w.feed(_sign_ins(kind, ip))
        else:
            w.direct(*_sign_ins(kind, ip))
        await respond.settle()

        [threat] = w.db.get_threats()
        assert (threat.threat_type, threat.severity) == (kind, severity)
        if home:
            assert (threat.auto_block_at, threat.status) == (None, ThreatStatus.open)
            assert (respond.router, w.db.get_blocked_ips(), w.db.get_pending_approvals()) == ([], [], [])
        else:
            assert threat.auto_block_at is not None and threat.status is ThreatStatus.blocked
            assert respond.router == [threat.source_ip]

    run(scenario)


def test_escalation_honeypots_and_approvals_do_not_block_a_home_device_or_its_neighbours(run, monkeypatch):  # noqa: F811
    class Honeypot:
        levels = []

        async def deploy_for_level(self, level):
            self.levels.append(level.name)

    async def scenario(w):
        respond = _Respond(w, monkeypatch)
        w.pipeline.honeypot = Honeypot()
        ip, neighbour = HOME[0], "192.168.1.99"
        w.db.upsert_profile(AttackerProfile(ip=neighbour, subnet_24="192.168.1.0/24", total_attempts=1))
        # 20 failures, a sign-in that raises the critical alert at PROFILED, then many more failures
        w.direct(*[_line(s, ip=ip) for s in range(20)], _line(20, ip=ip).replace("fail", "success"))
        await respond.settle()
        w.direct(*[_line(s, ip=ip) for s in range(21, 60)])
        await respond.settle()

        assert w.db.get_profile_by_ip(ip).escalation_level.name == "PROFILED"
        assert w.db.get_profile_by_ip(neighbour).escalation_level.name == "ALERT"
        assert Honeypot.levels  # deployed on this computer, as before
        approvals = w.db.get_pending_approvals()
        assert "escalate_to_investigate" in [a.action for a in approvals]
        assert not [a for a in approvals if "block" in a.action]
        for approval in approvals:
            w.pipeline.approval_manager.approve(approval.id)
        await respond.settle()
        assert (respond.router, w.db.get_blocked_ips()) == ([], [])

    run(scenario)


def test_a_home_device_can_be_blocked_by_hand(run, monkeypatch):  # noqa: F811
    async def scenario(w):
        respond = _Respond(w, monkeypatch)
        w.direct(*_sign_ins("brute_force_burst", HOME[0]))
        await respond.settle()
        [threat] = w.db.get_threats()
        assert await w.pipeline.block_threat(threat.id) == "blocked"
        assert respond.router == [HOME[0]] == [b.ip for b in w.db.get_blocked_ips()]

    run(scenario)


def test_an_alert_stored_with_a_deadline_before_the_update_is_not_blocked(run, monkeypatch):  # noqa: F811
    async def scenario(w):
        respond = _Respond(w, monkeypatch)
        overdue = _Clock.utcnow() - timedelta(minutes=5)
        for ip, kind in [(HOME[0], "brute_force_burst"), (HOME[1], "another_rule"), (INTERNET[0], "brute_force_burst")]:
            w.db.insert_threat(ThreatEvent(timestamp=overdue, threat_type=kind, source_ip=ip, auto_block_at=overdue))
        await respond.settle()
        assert sorted(respond.router) == [HOME[1], INTERNET[0]]  # only sign-ins are treated differently

    run(scenario)


def test_the_alert_says_that_home_devices_are_not_blocked(run):  # noqa: F811
    sent = []

    class Hub:
        async def notify(self, kind, severity, title, body, **kwargs):
            sent.append(body)

    async def scenario(w):
        w.direct(*_sign_ins("brute_force_burst", HOME[0]), *_sign_ins("brute_force_burst", INTERNET[0]))
        await asyncio.sleep(0)
        home, internet = w.threats
        assert NOTE in format_threat_message(home) and NOTE not in format_threat_message(internet)
        for threat in w.threats:
            await ecosystem_bridge.publish_threat_notification(threat, hub=Hub())
        assert NOTE in sent[0] and NOTE not in sent[1]
        async with w.client.get("/api/threats") as resp:
            assert {t["source_ip"]: t["home_device"] for t in await resp.json()} == {HOME[0]: True, INTERNET[0]: False}

    run(scenario)


@pytest.mark.parametrize("ip", HOME)
def test_home_addresses_are_not_looked_up_on_the_internet(ip):
    assert recon.is_private(ip) is True


@pytest.mark.parametrize("ip, stored", [
    ("2001:4860:0:0::8", "2001:4860::8"), ("FE80::1", "fe80::1"), ("::ffff:192.168.1.23", "192.168.1.23"),
])
def test_sign_ins_over_ipv6_are_read(ip, stored):
    event = parse_line(_line(ip=ip))
    assert (event.event_type, event.source_ip) == (EventType.LOGIN_FAIL, stored)


@pytest.mark.parametrize("ip", ["1:2", ":", "12:34:56"])
def test_something_that_is_not_an_address_is_not_taken_for_one(ip):
    assert parse_line(_line(ip=ip)).source_ip is None


# ── A mistyped password ─────────────────────────────────────────────


def _signs_in_after(*failures, ip=INTERNET[0]):
    """Which threats a detector raises; each number is failures followed by one success."""
    detector, raised, at = BruteForceDetector(), [], datetime(2026, 3, 4)
    for count in failures:
        for kind in [EventType.LOGIN_FAIL] * count + [EventType.LOGIN_SUCCESS]:
            at += timedelta(seconds=1)
            raised.append(detector.process(LogEvent(timestamp=at, source="HTTPD", message="", source_ip=ip, event_type=kind)))
    return [t.threat_type for t in raised if t]


@pytest.mark.parametrize("failures, raised", [
    ((1,), []),
    ((2,), []),
    ((3,), ["brute_force_success"]),
    ((2, 2), []),  # each success starts the count again
    ((2, 3), ["brute_force_burst", "brute_force_success"]),  # but does not hide five failures within an hour
    ((3, 1), ["brute_force_success"]),
])
def test_it_takes_three_failures_before_a_sign_in_to_raise_a_threat(failures, raised):
    assert _signs_in_after(*failures) == raised
