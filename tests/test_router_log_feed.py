"""Router logs that AegisSIEM sends through the Hub, and what the daemon says about its log sources."""
from __future__ import annotations

import asyncio
import copy
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

import daemon.aegissiem_daemon as daemon_mod
from daemon import ecosystem_bridge
from daemon.aegissiem_daemon import SyslogFileHandler, SyslogUDPProtocol, create_api
from daemon.db import Database
from daemon.detection import DetectionEngine
from daemon.models import BlockedIP, Severity, ThreatEvent, ThreatStatus, utc_now
from daemon.response import ResponsePipeline
from daemon.router_logs import RouterLogIntake

EVENTS = "/ecosystem/events"
IP = "45.227.253.13"


def _line(second: int = 0, *, ip: str = IP, prefix: str = "", host: str = "") -> str:
    return f"{prefix}Mar  4 03:55:{second:02d} {host}HTTPD: [LOGIN][https][Web] fail ({ip})"


def _data(lines, batch_id="batch-1", router="Home router"):
    return {"batch_id": batch_id, "lines": [{"line": line, "router": router} for line in lines]}


def _from_hub(data, *, kind="siem.router_log", secret=None, timestamp=None) -> dict:
    """The event as the Hub's bus delivers it: the envelope carries its own signature."""
    from ecosystem_client.contracts import build_event_envelope_v2

    return build_event_envelope_v2(
        kind, "aegissiem", data, secret or os.environ["ECOSYSTEM_HMAC_SECRET"], timestamp=timestamp
    )


def _from_peer(data) -> tuple[dict, dict]:
    """The same event from a peer that signs the request instead."""
    from ecosystem_auth.tokens import sign_request

    body = {"type": "siem.router_log", "data": data}
    return body, sign_request("POST", EVENTS, os.environ["ECOSYSTEM_HMAC_SECRET"], body=body)


class _World:
    """The API and both direct log inputs, on one database."""

    def __init__(self, tmp_path: Path):
        self.db = Database(str(tmp_path / "aegissiem.db"))
        self.engine = DetectionEngine(self.db)
        self.pipeline = ResponsePipeline(db=self.db)
        self.threats = []
        self.pipeline.handle_threat = self._record
        self.intake = RouterLogIntake("udp", port=5514)
        self.udp = SyslogUDPProtocol(self.engine, self.pipeline, self.intake)

    async def _record(self, threat):
        threat.id = self.db.insert_threat(threat)
        self.threats.append(threat)

    def direct(self, *lines):
        for line in lines:
            self.udp.datagram_received(line.encode(), ("192.168.1.1", 514))

    async def post(self, body, headers=None):
        async with self.client.post(EVENTS, json=body, headers=headers or {}) as resp:
            return resp.status, await resp.json()

    async def feed(self, lines, **kwargs):
        status, body = await self.post(_from_hub(_data(lines, **kwargs)))
        assert status == 200, body
        return body

    async def router_logs(self):
        async with self.client.get("/api/status") as resp:
            return (await resp.json())["router_logs"]

    @property
    def stored(self) -> list[str]:
        return [row[0] for row in self.db.conn.execute("SELECT raw_line FROM log_events ORDER BY id")]


@pytest.fixture
def run(eco_env):
    def _run(scenario):
        world = _World(eco_env)

        async def go():
            app = create_api(world.db, world.pipeline, engine=world.engine, intake=world.intake)
            async with TestClient(TestServer(app)) as world.client:
                await scenario(world)

        try:
            asyncio.run(go())
        finally:
            world.db.close()

    return _run


# ── The feed ────────────────────────────────────────────────────────


def test_lines_from_the_hub_are_stored_in_order_and_raise_a_threat(run):
    async def scenario(w):
        lines = [_line(s) for s in range(5)]
        await w.feed(lines)
        assert w.stored == lines
        assert [(t.threat_type, t.source_ip, t.router_name) for t in w.threats] == [
            ("brute_force_burst", IP, "Home router")
        ]

    run(scenario)


def test_current_firmware_lines_raise_threats_over_udp(run):
    async def scenario(w):
        w.direct(*[f"<12>Mar  4 03:55:{s:02d} RT-AX88U HTTPD: [LOGIN][https][Web] failed ({IP})\n" for s in range(5)],
                 f"<14>Mar  4 03:55:09 RT-AX88U HTTPD: [LOGIN][https][Web] successful ({IP})\n",
                 "<28>Mar  4 03:55:10 RT-AX88U dnsmasq[123]: possible DNS-rebind attack detected: nas.example\n")
        await asyncio.sleep(0)
        assert [(t.threat_type, t.router_name) for t in w.threats] == [
            ("brute_force_burst", "RT-AX88U"), ("brute_force_success", "RT-AX88U"), ("dns_rebind", "RT-AX88U")
        ]

    run(scenario)


def test_a_peer_that_signs_the_request_is_accepted_too(run):
    async def scenario(w):
        status, _ = await w.post(*_from_peer(_data([_line()])))
        assert (status, w.stored) == (200, [_line()])

    run(scenario)


def test_an_unknown_router_name_is_not_shown_as_a_name(run):
    async def scenario(w):
        await w.feed([_line(s) for s in range(5)], router="unknown")
        assert w.threats[0].router_name == "HTTPD"

    run(scenario)


def test_a_retried_batch_is_accepted_once(run):
    async def scenario(w):
        event = _from_hub(_data([_line(1), _line(2)]))
        first, second = await asyncio.gather(w.post(event), w.post(event))
        again = await w.post(_from_hub(_data([_line(1), _line(2)])))  # a new envelope, the same batch
        assert [first[0], second[0], again[0]] == [200, 200, 200]
        assert len(w.stored) == 2
        await w.feed([_line(3)], batch_id="batch-2")
        assert len(w.stored) == 3

    run(scenario)


def test_unsigned_forged_changed_and_old_events_are_refused(run):
    async def scenario(w):
        good = _from_hub(_data([_line()]))
        unsigned = {k: v for k, v in good.items() if k != "signature"}
        changed = copy.deepcopy(good)
        changed["data"]["lines"][0]["line"] = _line(ip="8.8.8.8")
        refused = [
            {"type": "siem.router_log", "data": _data([_line()])},
            unsigned,
            {**good, "signature": 5},
            changed,
            _from_hub(_data([_line()]), secret="some-other-secret-0123456789abcdef"),
            _from_hub(_data([_line()]), timestamp=time.time() - 3600),
            _from_hub(_data([_line()]), timestamp=time.time() + 3600),
        ]
        for body in refused:
            assert (await w.post(body))[0] == 401
        assert w.stored == []
        assert (await w.post(good, {"Sec-Fetch-Site": "cross-site"}))[0] == 403
        assert (await w.post(good))[0] == 200  # a refused copy does not use up the batch

    run(scenario)


def test_an_event_signature_does_not_open_the_freeze(run):
    async def scenario(w):
        assert (await w.post(_from_hub({"initiated_by": "hub"}, kind="policy.freeze")))[0] == 401
        assert w.pipeline.policy_engine.export_state()["frozen"] is False

    run(scenario)


@pytest.mark.parametrize("data", [
    {},
    {"lines": [{"line": "x", "router": "r"}]},
    {"batch_id": "", "lines": [{"line": "x", "router": "r"}]},
    {"batch_id": 7, "lines": [{"line": "x", "router": "r"}]},
    {"batch_id": "b" * 201, "lines": [{"line": "x", "router": "r"}]},
    {"batch_id": "b"},
    {"batch_id": "b", "lines": []},
    {"batch_id": "b", "lines": "x"},
    {"batch_id": "b", "lines": ["x"]},
    {"batch_id": "b", "lines": [{"router": "r"}]},
    {"batch_id": "b", "lines": [{"line": "x"}]},
    {"batch_id": "b", "lines": [{"line": 5, "router": "r"}]},
    {"batch_id": "b", "lines": [{"line": "x", "router": None}]},
    {"batch_id": "b", "lines": [{"line": "x" * 1001, "router": "r"}]},
    {"batch_id": "b", "lines": [{"line": "x", "router": "r"}] * 51},
])
def test_a_bad_batch_is_refused_whole(run, data):
    async def scenario(w):
        batch = dict(data)
        if isinstance(data.get("lines"), list) and data["lines"]:
            batch["lines"] = [{"line": _line(), "router": "r"}, *data["lines"]]  # a good line comes first
        status, body = await w.post(_from_hub(batch))
        assert (status, w.stored) == (400, [])
        assert body["detail"]

    run(scenario)


def test_the_largest_batch_is_accepted(run):
    async def scenario(w):
        long_line = _line() + " " + "é" * (1000 - len(_line()) - 1)
        await w.feed([long_line] * 50)
        assert len(w.stored) == 50

    run(scenario)


def test_one_unreadable_line_does_not_stop_the_rest(run):
    async def scenario(w):
        await w.feed([_line(1), "no log line", _line(2)])
        assert w.stored == [_line(1), _line(2)]
        assert (await w.router_logs())["unreadable_lines"] == 1

    run(scenario)


@pytest.mark.parametrize("direct_copy_first", [True, False])
def test_a_line_that_cannot_be_stored_is_taken_from_the_retry(run, monkeypatch, direct_copy_first):
    async def scenario(w):
        lines = [_line(1), _line(2), _line(3)]
        if direct_copy_first:
            w.direct(_line(1))
        store, broken = w.db.insert_log_event, [True]

        def failing(event):
            if broken[0] and event.raw_line == _line(2):
                raise RuntimeError("disk full")
            return store(event)

        monkeypatch.setattr(w.db, "insert_log_event", failing)
        event = _from_hub(_data(lines))
        assert (await w.post(event))[0] == 503
        assert w.stored == [_line(1), _line(3)]
        assert (await w.post(event))[0] == 503
        broken[0] = False
        assert (await w.post(event))[0] == 200
        assert (await w.post(event))[0] == 200
        assert w.stored == [_line(1), _line(3), _line(2)]
        w.direct(*lines[1 if direct_copy_first else 0:])
        assert len(w.stored) == 3
        assert w.db.get_profile_by_ip(IP).total_attempts == 3

    run(scenario)


def test_a_line_is_stored_once_when_old_lines_cannot_be_removed_at_first(run, monkeypatch):
    async def scenario(w):
        trim, broken = w.db._trim_log_ring, [True]

        def failing():
            if broken[0]:
                raise RuntimeError("disk full")
            trim()

        monkeypatch.setattr(w.db, "_trim_log_ring", failing)
        event = _from_hub(_data([_line()]))
        assert (await w.post(event))[0] == 503
        assert w.stored == []
        broken[0] = False
        assert (await w.post(event))[0] == 200
        assert w.stored == [_line()]

    run(scenario)


def test_a_stored_line_is_not_stored_again_when_checking_it_fails(run, monkeypatch):
    async def scenario(w):
        def failing(*args, **kwargs):
            raise RuntimeError("a bug in a detector")

        monkeypatch.setattr(w.engine, "process_event", failing)
        event = _from_hub(_data([_line(1), _line(2)]))
        assert (await w.post(event))[0] == 200
        assert (await w.post(event))[0] == 200
        assert w.stored == [_line(1), _line(2)]

    run(scenario)


def test_an_attack_is_reported_even_if_the_profile_cannot_be_saved(run, monkeypatch):
    async def scenario(w):
        def failing(profile):
            raise RuntimeError("disk full")

        monkeypatch.setattr(w.db, "upsert_profile", failing)
        await w.feed([_line(s) for s in range(5)])
        assert [t.threat_type for t in w.threats] == ["brute_force_burst"]
        assert len(w.stored) == 5

    run(scenario)


# ── The same line from two sources ──────────────────────────────────


@pytest.mark.parametrize("direct_first", [True, False])
def test_a_line_from_both_sources_counts_once(run, direct_first):
    async def scenario(w):
        # The router's own copy has a priority and a host name; AegisSIEM's does not.
        direct = [_line(s, prefix="<134>", host="RT-AX88U ") for s in range(4)]
        if direct_first:
            w.direct(*direct)
        await w.feed([_line(s) for s in range(4)])
        if not direct_first:
            w.direct(*direct)
        assert len(w.stored) == 4
        assert w.db.get_profile_by_ip(IP).total_attempts == 4
        assert w.threats == []

    run(scenario)


def test_repeats_within_one_source_all_count(run):
    """Five tries in the same second give five equal lines, and are still five tries."""
    async def scenario(w):
        w.direct(*[_line(0)] * 5)
        assert len(w.stored) == 5
        await w.feed([_line(0)] * 5)
        assert len(w.stored) == 5
        await w.feed([_line(0)] * 2, batch_id="batch-2")  # two more than the router sent directly
        assert len(w.stored) == 7
        w.direct(*[_line(0)] * 2)
        assert len(w.stored) == 7

    run(scenario)


@pytest.mark.parametrize("direct_first", [True, False])
def test_an_attack_seen_by_both_sources_raises_one_threat(run, direct_first):
    async def scenario(w):
        lines = [_line(s) for s in range(5)] + [_line(6).replace("fail", "success")]
        if direct_first:
            w.direct(*lines)
        await w.feed(lines)
        if not direct_first:
            w.direct(*lines)
        assert [t.threat_type for t in w.threats] == ["brute_force_burst", "brute_force_success"]
        assert len(w.stored) == 6

    run(scenario)


def test_a_forged_copy_sent_first_does_not_hide_a_break_in(run):
    """UDP is unsigned: anyone on the network can send a line before it really happens."""
    async def scenario(w):
        success = _line(9).replace("fail", "success")
        w.direct(success)
        await w.feed([_line(s) for s in range(3)] + [success])
        assert [t.threat_type for t in w.threats] == ["brute_force_success"]

    run(scenario)


def test_a_forged_line_with_a_later_time_does_not_hide_an_attack(run):
    async def scenario(w):
        lines = [_line(s) for s in range(5)]
        later = lines[0].replace("Mar  4", "Mar  9")
        w.direct(*lines[:4], later, lines[4])
        await w.feed(lines)
        # The forged line is counted over UDP and raises an alert beside the real one
        assert [(t.threat_type, t.raw_log) for t in w.threats] == [
            ("brute_force_burst", later), ("brute_force_burst", lines[4])
        ]

    run(scenario)


def _deauth(second: int, *, minute: int = 55, mac: str = "AA:BB:CC:DD:EE:FF") -> str:
    return (f"Mar  4 03:{minute:02d}:{second:02d} wlceventd: wlceventd_proc_event(527): eth7: "
            f"Deauth_ind {mac}, status: 0, reason: Unspecified reason (1), rssi:0")


@pytest.mark.parametrize("make_line, count, kind", [(_deauth, 20, "deauth_flood"), (_line, 5, "brute_force_burst")])
def test_sources_that_notice_an_attack_on_different_lines_raise_one_threat(run, make_line, count, kind):
    async def scenario(w):
        lines = [make_line(s) for s in range(count + 1)]
        w.direct(*lines[1:])  # the first datagram was lost
        await w.feed(lines[::-1][1:])
        assert [t.threat_type for t in w.threats] == [kind]

    run(scenario)


def _forged_burst():
    """Five false attempts dated 55 minutes ahead."""
    return [_line(s).replace("03:55", "04:50") for s in range(5)]


def _has_full_delay(threat) -> bool:
    return abs(threat.auto_block_at - utc_now() - timedelta(hours=3)) < timedelta(minutes=1)


def test_the_feed_corrects_an_alert_that_forged_lines_raised(run):
    async def scenario(w):
        w.direct(*_forged_burst())
        await w.feed([_line(s) for s in range(5)])
        [threat] = w.db.get_threats()
        assert threat.timestamp.strftime("%H:%M:%S") == "03:55:04"
        assert _has_full_delay(threat)
        assert (threat.router_name, threat.raw_log) == ("Home router", _line(4))

    run(scenario)


@pytest.mark.parametrize("first_is_stored", [True, False])
def test_both_sources_at_the_same_moment_raise_one_alert(run, first_is_stored):
    async def scenario(w):
        record, calls = w.pipeline.handle_threat, []

        async def handle(threat):
            calls.append(threat)
            if len(calls) == 1 and not first_is_stored:
                raise RuntimeError("disk full")
            await record(threat)

        w.pipeline.handle_threat = handle
        lines = [_line(s) for s in range(5)]
        w.direct(*_forged_burst())
        if not first_is_stored:
            await asyncio.sleep(0)  # its alert is lost
            await asyncio.sleep(0)
        # Before the first alert is stored, unless that failed
        daemon_mod._ingest_lines(w.engine, w.pipeline, [(line, "Home router") for line in lines], w.intake, "aegissiem")
        await asyncio.sleep(0)
        [threat] = w.db.get_threats()
        assert (threat.router_name, threat.raw_log, threat.timestamp.minute) == ("Home router", lines[4], 55)
        assert _has_full_delay(threat)
        assert len(calls) == (1 if first_is_stored else 2)

    run(scenario)


@pytest.mark.parametrize("feed_is_first", [True, False])
@pytest.mark.parametrize("moment", ["before the first alert fails", "right after it failed", "later"])
def test_the_second_report_survives_when_the_first_alert_cannot_be_stored(run, moment, feed_is_first):
    async def scenario(w):
        record, calls = w.pipeline.handle_threat, []
        lines = [_line(s) for s in range(5)]

        def feed():
            pairs = [(line, "Home router") for line in lines]
            daemon_mod._ingest_lines(w.engine, w.pipeline, pairs, w.intake, "aegissiem")

        def direct():
            w.direct(*_forged_burst())

        first, second = (feed, direct) if feed_is_first else (direct, feed)

        async def handle(threat):
            calls.append(threat)
            if len(calls) == 1:
                if moment == "right after it failed":
                    asyncio.get_running_loop().call_soon(second)  # runs before the task's own callbacks
                raise RuntimeError("disk full")
            await record(threat)

        w.pipeline.handle_threat = handle
        first()
        if moment == "before the first alert fails":
            second()
        for _ in range(5):
            await asyncio.sleep(0)
        if moment == "later":
            second()
            await asyncio.sleep(0)
        [threat] = w.db.get_threats()
        # AegisSIEM's details count, whichever report was saved
        assert (threat.router_name, threat.raw_log, threat.timestamp.minute) == ("Home router", lines[4], 55)
        assert _has_full_delay(threat)
        assert len(calls) == 2

    run(scenario)


def test_forged_lines_do_not_change_an_alert_from_the_feed(run):
    async def scenario(w):
        await w.feed([_line(s) for s in range(5)])
        before = w.db.get_threats()
        w.direct(*_forged_burst())
        await asyncio.sleep(0)
        assert w.db.get_threats() == before

    run(scenario)


@pytest.mark.parametrize("status", ["resolved", "acknowledged"])
def test_an_alert_that_was_dealt_with_does_not_hide_the_same_attack_in_the_feed(run, status):
    async def scenario(w):
        w.direct(*_forged_burst())
        await asyncio.sleep(0)
        w.db.update_threat_status(w.threats[0].id, ThreatStatus(status))
        await w.feed([_line(s) for s in range(5)])
        assert [t.status.value for t in sorted(w.db.get_threats(), key=lambda t: t.id)] == [status, "open"]

    run(scenario)


def test_a_new_alert_beside_one_that_was_dealt_with_covers_both_sources(run):
    async def scenario(w):
        lines = [_line(s) for s in range(5)]
        w.direct(*_forged_burst(), _line(9).replace("fail", "success").replace("03:55", "04:50"))
        await asyncio.sleep(0)
        for threat in w.threats:
            w.db.update_threat_status(threat.id, ThreatStatus.resolved)
        await w.feed(lines)
        w.direct(*lines)  # the same new attack, now over UDP
        await asyncio.sleep(0)
        assert [t.threat_type for t in w.db.get_threats(status="open")] == ["brute_force_burst"]

    run(scenario)


def test_an_alert_whose_block_was_called_off_does_not_hide_a_later_attack(run):
    async def scenario(w):
        w.direct(*_forged_burst())
        await asyncio.sleep(0)
        w.db.clear_auto_block_deadline(w.threats[0].id)
        await w.feed([_line(s) for s in range(5)])
        called_off, real = sorted(w.db.get_threats(), key=lambda t: t.id)
        assert called_off.auto_block_at is None
        assert _has_full_delay(real)

    run(scenario)


@pytest.mark.parametrize("still_blocked", [True, False])
def test_a_blocked_alert_covers_an_attack_only_while_the_address_is_blocked(run, still_blocked):
    async def scenario(w):
        w.direct(*_forged_burst())
        await asyncio.sleep(0)
        w.db.insert_blocked_ip(BlockedIP(ip=IP))
        w.db.update_threat_status(w.threats[0].id, ThreatStatus.blocked)
        if not still_blocked:
            w.db.unblock_ip(IP)
        await w.feed([_line(s) for s in range(5)])
        statuses = [t.status.value for t in sorted(w.db.get_threats(), key=lambda t: t.id)]
        assert statuses == (["blocked"] if still_blocked else ["blocked", "open"])

    run(scenario)


def test_an_alert_whose_unblock_waits_for_the_router_does_not_hide_a_later_attack(run):
    async def scenario(w):
        w.direct(*_forged_burst())
        await asyncio.sleep(0)
        w.db.insert_blocked_ip(BlockedIP(ip=IP))
        w.db.update_threat_status(w.threats[0].id, ThreatStatus.blocked)
        w.db.clear_auto_block_deadline(w.threats[0].id)  # denied, but the router does not answer
        await w.feed([_line(s) for s in range(5)])
        _, real = sorted(w.db.get_threats(), key=lambda t: t.id)
        assert real.status is ThreatStatus.open
        assert _has_full_delay(real)

    run(scenario)


@pytest.mark.parametrize("same_time", [True, False])
@pytest.mark.parametrize("called_off", [True, False])
@pytest.mark.parametrize("address_blocked", [True, False])
@pytest.mark.parametrize("status", list(ThreatStatus))
def test_an_alert_is_corrected_only_while_it_protects(tmp_path, status, address_blocked, called_off, same_time):
    seen = datetime(2026, 3, 4, 3, 55)

    def threat(at):
        return ThreatEvent(timestamp=at, threat_type="brute_force_burst", source_ip=IP, severity=Severity.HIGH,
                           raw_log="log", auto_block_at=at + timedelta(hours=3))

    db = Database(tmp_path / "states.db")
    known = db.insert_threat(threat(seen))
    db.update_threat_status(known, status)
    if address_blocked:
        db.insert_blocked_ip(BlockedIP(ip=IP))
    if called_off:
        db.clear_auto_block_deadline(known)

    corrected = db.correct_threat(known, threat(seen if same_time else seen + timedelta(minutes=5)))

    in_force = status is ThreatStatus.open or (status is ThreatStatus.blocked and address_blocked)
    assert corrected is (in_force and (same_time or not called_off))
    assert (db.get_threat(known).auto_block_at is None) is called_off
    db.close()


def test_a_block_that_was_called_off_stays_off(run):
    async def scenario(w):
        lines = [_line(s) for s in range(5)]
        w.direct(*lines)
        await asyncio.sleep(0)
        w.db.clear_auto_block_deadline(w.threats[0].id)
        await w.feed(lines)
        [threat] = w.db.get_threats()
        assert threat.auto_block_at is None

    run(scenario)


def test_separate_attacks_seen_by_one_source_each_are_both_reported(run):
    async def scenario(w):
        w.direct(*[_deauth(s, minute=10) for s in range(20)])
        await w.feed([_deauth(s, minute=30) for s in range(20)], batch_id="later")
        await w.feed([_deauth(s, minute=10, mac="AA:BB:CC:00:00:01") for s in range(20)], batch_id="other device")
        assert [t.threat_type for t in w.threats] == ["deauth_flood"] * 3

    run(scenario)


def test_repeated_floods_seen_by_both_sources_are_reported_once_each(run):
    async def scenario(w):
        lines = [_deauth(s) for s in range(40)]
        w.direct(*lines)
        await w.feed(lines)
        assert [t.threat_type for t in w.threats] == ["deauth_flood"] * 2

    run(scenario)


def test_an_expired_count_does_not_hide_a_new_line():
    now = [0.0]
    intake = RouterLogIntake("off", clock=lambda: now[0])
    event = daemon_mod.parse_line(_line())
    assert [intake.is_new(event, "udp") for _ in range(5)] == [True] * 5
    now[0] = 2 * 3600.0
    assert intake.is_new(event, "aegissiem") is True


def test_old_lines_are_forgotten():
    now = [0.0]
    intake = RouterLogIntake("off", clock=lambda: now[0])
    event = daemon_mod.parse_line(_line())
    assert intake.is_new(event, "udp") is True
    assert intake.is_new(event, "aegissiem") is False
    now[0] = 2 * 3600.0
    assert intake.is_new(event, "aegissiem") is True


def test_memory_for_lines_and_batches_is_limited(monkeypatch):
    monkeypatch.setattr("daemon.router_logs.MAX_REMEMBERED_LINES", 10)
    monkeypatch.setattr("daemon.router_logs.MAX_REMEMBERED_BATCHES", 10)
    intake = RouterLogIntake("off")
    for n in range(50):
        intake.is_new(daemon_mod.parse_line(_line(n)), "udp")
        assert intake.unfinished_lines(str(n), 2) == [0, 1]
        intake.finish_batch(str(n), failed=[])
    assert intake.unfinished_lines("49", 2) == []
    assert len(intake._lines) <= 10 and len(intake._batches) <= 10


# ── What the daemon says about its sources ──────────────────────────


def test_status_says_nothing_has_arrived_yet(run):
    async def scenario(w):
        logs = await w.router_logs()
        assert (logs["source"], logs["port"], logs["available"]) == ("udp", 5514, True)
        assert (logs["last_received_at"], logs["last_received_from"], logs["lines_received"]) == (None, None, 0)
        assert datetime.fromisoformat(logs["since"]).utcoffset() == timedelta(0)

    run(scenario)


def test_status_gives_the_time_and_source_of_the_last_line(run):
    async def scenario(w):
        w.direct("<30>Mar  4 03:55:16 RT-AX88U watchdog: start ddns.")  # not a security event
        logs = await w.router_logs()
        assert (logs["last_received_from"], logs["lines_received"]) == ("udp", 1)
        age = datetime.now(timezone.utc) - datetime.fromisoformat(logs["last_received_at"])
        assert timedelta(0) <= age < timedelta(seconds=30)
        await w.feed([_line()])
        logs = await w.router_logs()
        assert (logs["last_received_from"], logs["lines_received"]) == ("aegissiem", 2)

    run(scenario)


def test_text_that_is_not_a_log_line_is_not_reported_as_logs(run):
    async def scenario(w):
        w.direct("hello", "")
        logs = await w.router_logs()
        assert (logs["last_received_at"], logs["lines_received"], logs["unreadable_lines"]) == (None, 0, 1)

    run(scenario)


def test_status_says_whether_the_log_file_exists(tmp_path):
    log = tmp_path / "syslog"
    intake = RouterLogIntake("file", path=str(log))
    assert intake.status()["path"] == str(log)
    assert intake.status()["available"] is False
    log.write_text("")
    assert intake.status()["available"] is True
    intake.watching = False  # the system refused to watch the folder
    assert intake.status()["available"] is False


def test_the_file_source_is_counted(tmp_path):
    log = tmp_path / "syslog"
    log.write_text("")

    async def go():
        db = Database(tmp_path / "test.db")
        intake = RouterLogIntake("file", path=str(log))
        handler = SyslogFileHandler(DetectionEngine(db), None, asyncio.get_running_loop(), intake)
        handler.set_file(str(log))
        log.write_text(_line(1) + "\n" + _line(2) + "\n")
        handler._read_new_lines()
        await asyncio.sleep(0)
        db.close()
        return intake.status()

    status = asyncio.run(go())
    assert (status["last_received_from"], status["lines_received"], status["unreadable_lines"]) == ("file", 2, 0)


# ── Startup ─────────────────────────────────────────────────────────


def test_the_daemon_asks_the_hub_for_router_logs(monkeypatch):
    ecosystem_bridge._ensure_ecosystem_paths()
    import ecosystem_hub

    asked = {}

    class Hub:
        def __init__(self, **kwargs):
            asked.update(kwargs)
            self.role = ecosystem_hub.HubRole.JOIN

        async def start(self):
            return "joined"

    monkeypatch.setattr(ecosystem_hub, "HubRuntime", Hub)
    monkeypatch.setattr(ecosystem_bridge, "_active_hub", None)
    asyncio.run(ecosystem_bridge.start_daemon_hub(8088))
    assert asked["subscriptions"] == ["siem.router_log"]


@pytest.mark.parametrize("can_watch", [True, False])
def test_a_daemon_without_a_log_file_starts_and_takes_the_feed(eco_env, monkeypatch, can_watch):
    from test_first_run_secret import _run_daemon

    for name in ("AEGISSIEM_PORT", "ASUSGUARD_PORT", "AEGISSIEM_API_HOST", "ECOSYSTEM_MODE", "ECOSYSTEM_BIND_HOST"):
        monkeypatch.delenv(name, raising=False)
    log = eco_env / "syslog"
    if not can_watch:
        log.write_text("")
        class Observer(daemon_mod.Observer().__class__):
            def start(self):  # as when the folder is missing on Linux or Windows, or may not be read
                raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(daemon_mod, "Observer", Observer)

    async def scenario(client):
        async with client.get("/api/status") as resp:
            logs = (await resp.json())["router_logs"]
        assert (logs["source"], logs["path"], logs["available"]) == ("file", str(log), False)
        async with client.post(EVENTS, json=_from_hub(_data([_line()]))) as resp:
            assert resp.status == 200
        async with client.get("/api/status") as resp:
            logs = (await resp.json())["router_logs"]
        assert (logs["last_received_from"], logs["lines_received"]) == ("aegissiem", 1)

    _run_daemon(eco_env, monkeypatch, scenario, syslog_mode="file", syslog_path=str(log))
