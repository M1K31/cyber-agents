"""The HTTP API stays on this machine, and GeoIP lookups stay off, until opted in."""
from __future__ import annotations

import asyncio
import signal

import httpx
import pytest

import daemon.aegissiem_daemon as daemon_mod
from daemon import ecosystem_bridge, recon
from daemon.db import Database

PUBLIC_IP = "45.227.253.13"
_SETTINGS = (
    "AEGISSIEM_PORT",
    "ASUSGUARD_PORT",
    "AEGISSIEM_API_HOST",
    "AEGISSIEM_GEOIP_LOOKUP",
    "ECOSYSTEM_MODE",
    "ECOSYSTEM_BIND_HOST",
)


@pytest.fixture(autouse=True)
def _clean_settings(monkeypatch):
    for name in _SETTINGS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def run_until_ready(eco_env, monkeypatch):
    """Start the whole daemon on a free port, return what it did, and stop it.

    Everything it writes stays under tmp_path; the hub is not contacted.
    """

    def run(**config):
        syslog = eco_env / "syslog"
        syslog.write_text("")
        settings = {
            "db_path": str(eco_env / "aegissiem.db"),
            "syslog_mode": "file",
            "syslog_path": str(syslog),
            "api_port": 0,
            **config,
        }
        seen = {}
        handlers = {}

        class Runner(daemon_mod.web.AppRunner):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                seen["runner"] = self

        class Pipeline(daemon_mod.ResponsePipeline):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                seen["pipeline"] = self

        async def hub_started(api_port):
            seen["addresses"] = list(seen["runner"].addresses)
            asyncio.get_running_loop().call_soon(lambda: handlers[signal.SIGTERM]())

        monkeypatch.setattr(daemon_mod, "load_config", lambda: settings)
        monkeypatch.setattr(daemon_mod, "write_threat_json", lambda *a, **k: None)
        monkeypatch.setattr(daemon_mod.web, "AppRunner", Runner)
        monkeypatch.setattr(daemon_mod, "ResponsePipeline", Pipeline)
        monkeypatch.setattr(ecosystem_bridge, "start_daemon_hub", hub_started)

        async def go():
            loop = asyncio.get_running_loop()
            monkeypatch.setattr(loop, "add_signal_handler", handlers.__setitem__)
            await asyncio.wait_for(daemon_mod.run_daemon(), timeout=20)

        asyncio.run(go())
        return seen

    return run


def test_api_listens_on_loopback_only_by_default(run_until_ready):
    seen = run_until_ready()
    assert [host for host, _port in seen["addresses"]] == ["127.0.0.1"]


def test_api_listens_on_all_interfaces_when_config_opts_in(run_until_ready):
    seen = run_until_ready(api_host="0.0.0.0")
    assert [host for host, _port in seen["addresses"]] == ["0.0.0.0"]


@pytest.mark.parametrize(
    ("env", "config", "expected"),
    [
        ({}, {}, "127.0.0.1"),
        ({}, {"api_host": None}, "127.0.0.1"),
        ({}, {"api_host": " "}, "127.0.0.1"),
        ({}, {"api_host": "192.168.1.5"}, "192.168.1.5"),
        ({"AEGISSIEM_API_HOST": "0.0.0.0"}, {"api_host": "127.0.0.1"}, "0.0.0.0"),
        ({"ECOSYSTEM_MODE": "lan"}, {}, "0.0.0.0"),
        ({"ECOSYSTEM_MODE": "local"}, {}, "127.0.0.1"),
        ({"ECOSYSTEM_BIND_HOST": "192.168.1.5"}, {}, "192.168.1.5"),
        # This daemon's own setting is more specific than the ecosystem-wide one.
        ({"ECOSYSTEM_MODE": "lan"}, {"api_host": "127.0.0.1"}, "127.0.0.1"),
        ({"ECOSYSTEM_MODE": "lan", "AEGISSIEM_API_HOST": "127.0.0.1"}, {}, "127.0.0.1"),
    ],
)
def test_api_host_resolution(monkeypatch, env, config, expected):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert daemon_mod.resolve_api_host(config) == expected


@pytest.mark.parametrize(
    ("host", "probed"),
    [
        ("127.0.0.1", ["127.0.0.1"]),
        ("0.0.0.0", ["127.0.0.1"]),
        ("192.168.1.5", ["127.0.0.1", "192.168.1.5"]),
        ("::1", ["127.0.0.1", "[::1]"]),
        ("::", ["127.0.0.1", "[::1]"]),
    ],
)
def test_second_daemon_check_covers_the_configured_address(monkeypatch, host, probed):
    urls = []

    def fake_get(url, timeout):
        urls.append(url)
        raise httpx.ConnectError("nothing there")

    monkeypatch.setattr(httpx, "get", fake_get)
    daemon_mod._abort_if_already_serving(8088, host)
    assert urls == [f"http://{h}:8088/api/status" for h in probed]


def test_second_daemon_check_exits_when_the_configured_address_answers(monkeypatch):
    def fake_get(url, timeout):
        if "192.168.1.5" in url:
            return httpx.Response(200)
        raise httpx.ConnectError("nothing there")

    monkeypatch.setattr(httpx, "get", fake_get)
    with pytest.raises(SystemExit):
        daemon_mod._abort_if_already_serving(8088, "192.168.1.5")


# ── GeoIP ───────────────────────────────────────────────────────────


@pytest.fixture
def lookups(monkeypatch):
    """Replace the lookups that leave the machine and record which ones ran."""
    ran = []

    async def whois(ip):
        ran.append("whois")
        return {"org": "Example Org", "netblock": None, "country": "US", "abuse_contact": None}

    async def rdns(ip):
        ran.append("rdns")
        return "host.example"

    async def geoip(ip):
        ran.append("geoip")
        return {"country": "United States", "city": "Austin", "asn": "AS1", "asn_org": "Example"}

    monkeypatch.setattr(recon, "whois_lookup", whois)
    monkeypatch.setattr(recon, "reverse_dns", rdns)
    monkeypatch.setattr(recon, "geoip_lookup", geoip)
    return ran


def test_recon_skips_geoip_by_default_and_keeps_the_other_lookups(tmp_path, lookups):
    db = Database(tmp_path / "test.db")
    profile = asyncio.run(recon.run_recon(db, PUBLIC_IP))
    db.close()
    assert sorted(lookups) == ["rdns", "whois"]
    assert (profile.whois_org, profile.reverse_dns, profile.country) == ("Example Org", "host.example", "US")
    assert profile.city is None


def test_recon_uses_geoip_when_opted_in(tmp_path, lookups):
    db = Database(tmp_path / "test.db")
    profile = asyncio.run(recon.run_recon(db, PUBLIC_IP, geoip=True))
    db.close()
    assert "geoip" in lookups
    assert (profile.country, profile.city) == ("United States", "Austin")


@pytest.mark.parametrize(("config", "expected"), [({}, False), ({"geoip_lookup": True}, True)])
def test_a_threat_reaches_geoip_only_when_config_opts_in(run_until_ready, monkeypatch, config, expected):
    from datetime import datetime

    from daemon import response
    from daemon.models import Severity, ThreatEvent

    pipeline = run_until_ready(**config)["pipeline"]
    calls = []

    async def fake_recon(db, ip, *, geoip=False):
        calls.append((ip, geoip))

    monkeypatch.setattr(response, "run_recon", fake_recon)
    monkeypatch.setattr(response, "notify", lambda *a, **k: None)
    pipeline.db = Database(pipeline.db.db_path)
    try:
        asyncio.run(
            pipeline.handle_threat(
                ThreatEvent(
                    timestamp=datetime(2026, 3, 4),
                    router_name="router",
                    threat_type="brute_force_burst",
                    source_ip=PUBLIC_IP,
                    severity=Severity.HIGH,
                    raw_log="",
                )
            )
        )
    finally:
        pipeline.db.close()
    assert calls == [(PUBLIC_IP, expected)]


@pytest.mark.parametrize(
    ("env", "config", "expected"),
    [
        (None, {}, False),
        (None, {"geoip_lookup": True}, True),
        (None, {"geoip_lookup": "false"}, False),
        (None, {"geoip_lookup": "yes"}, True),
        ("1", {}, True),
        ("true", {}, True),
        ("0", {"geoip_lookup": True}, False),
        ("", {"geoip_lookup": True}, True),
        ("maybe", {}, False),
    ],
)
def test_geoip_opt_in_resolution(monkeypatch, env, config, expected):
    if env is not None:
        monkeypatch.setenv("AEGISSIEM_GEOIP_LOOKUP", env)
    assert daemon_mod.resolve_geoip_lookup(config) is expected
