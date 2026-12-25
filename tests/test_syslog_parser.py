"""Router log lines, in every form they reach the daemon."""
from __future__ import annotations

from datetime import datetime

import time

import pytest

from daemon.models import EventType
from daemon.syslog_parser import MAX_LINE_LENGTH, dns_rebind_name, parse_line

IP = "45.227.253.13"
MAC = "AA:BB:CC:DD:EE:FF"
FAIL = f"[LOGIN][https][Web] fail ({IP})"
DEAUTH = f"wlceventd_proc_event(527): eth7: Deauth_ind {MAC}, status: 0, reason: Unspecified reason (1), rssi:0"
AT = datetime(2026, 3, 4, 3, 55, 16)


def _fields(line: str):
    event = parse_line(line, year=2026)
    return event and (event.timestamp, event.source, event.message, event.event_type, event.source_ip, event.mac_address)


@pytest.mark.parametrize("rest, source, message, kind, ip, mac", [
    (f"router: HTTPD: {FAIL}", "router", f"HTTPD: {FAIL}", EventType.LOGIN_FAIL, IP, None),
    (f"router: HTTPD: [LOGIN][http][APP] captcha error ({IP})", "router",
     f"HTTPD: [LOGIN][http][APP] captcha error ({IP})", EventType.CAPTCHA_ERROR, IP, None),
    (f"httpd[812]: HTTPD: [LOGIN][https][Web] success ({IP})", "httpd[812]",
     f"HTTPD: [LOGIN][https][Web] success ({IP})", EventType.LOGIN_SUCCESS, IP, None),
    (f"wlceventd: {DEAUTH}", "wlceventd", DEAUTH, EventType.DEAUTH, None, MAC),
    ("dnsmasq[123]: DNS rebind attack: x.example", "dnsmasq[123]", "DNS rebind attack: x.example",
     EventType.DNS_REBIND, None, None),
    ("watchdog: start ddns.", "watchdog", "start ddns.", EventType.OTHER, None, None),
])
def test_existing_formats_parse_as_before(rest, source, message, kind, ip, mac):
    assert _fields(f"Mar  4 03:55:16 {rest}") == (AT, source, message, kind, ip, mac)


@pytest.mark.parametrize("line", [
    "", "   ", "not a log line", "Mar  4 03:55:16 no program name here", "Feb 31 03:55:16 router: x",
    "Mar  4 03:55:16 last message repeated: twice", "<134>", "<9999>Mar  4 03:55:16 router: x",
])
def test_other_text_is_still_not_a_log_line(line):
    assert parse_line(line, year=2026) is None


@pytest.mark.parametrize("outcome, kind", [
    ("fail", EventType.LOGIN_FAIL), ("captcha error", EventType.CAPTCHA_ERROR), ("success", EventType.LOGIN_SUCCESS),
])
def test_a_login_line_that_starts_with_httpd_is_a_login(outcome, kind):
    event = parse_line(f"Mar  4 03:55:16 HTTPD: [LOGIN][https][Web] {outcome} ({IP})", year=2026)
    assert (event.source, event.event_type, event.source_ip) == ("HTTPD", kind, IP)


@pytest.mark.parametrize("rest", [f"HTTPD: {FAIL}", f"router: HTTPD: {FAIL}", f"wlceventd: {DEAUTH}", "watchdog: start ddns."])
@pytest.mark.parametrize("prefix, host", [("<134>", ""), ("", "RT-AX88U "), ("<4>", "RT-AX88U "), ("", "192.168.1.1 "), ("", "fe80::1 ")])
def test_a_priority_and_a_host_name_change_nothing_else(rest, prefix, host):
    plain = _fields(f"Mar  4 03:55:16 {rest}")
    assert plain is not None
    assert _fields(f"{prefix}Mar  4 03:55:16 {host}{rest}") == plain


def test_the_host_name_is_kept_as_the_router_and_the_priority_is_dropped():
    event = parse_line(f"<134>Mar  4 03:55:16 RT-AX88U HTTPD: {FAIL}\n", year=2026)
    assert event.router == "RT-AX88U"
    assert event.raw_line == f"Mar  4 03:55:16 RT-AX88U HTTPD: {FAIL}"
    assert parse_line(f"Mar  4 03:55:16 HTTPD: {FAIL}", year=2026).router == ""


# ── What the firmware writes ────────────────────────────────────────
# From the published source: httpd/web.c, dnsmasq/src/forward.c and
# busybox/sysklogd/syslogd.c, which puts a priority and a host name on every
# line it sends over the network.


@pytest.mark.parametrize("outcome, kind", [
    ("fail", EventType.LOGIN_FAIL), ("failed", EventType.LOGIN_FAIL),
    ("success", EventType.LOGIN_SUCCESS), ("successful", EventType.LOGIN_SUCCESS),
    ("captcha error", EventType.CAPTCHA_ERROR),
])
@pytest.mark.parametrize("channel", ["[http][Web]", "[https][APP]"])
def test_both_spellings_of_a_sign_in_are_read(outcome, kind, channel):
    event = parse_line(f"Mar  4 03:55:16 HTTPD: [LOGIN]{channel} {outcome} ({IP})", year=2026)
    assert (event.event_type, event.source_ip) == (kind, IP)


@pytest.mark.parametrize("outcome", ["failure", "successfully", "fail ed"])
def test_other_words_are_not_a_sign_in(outcome):
    assert parse_line(f"Mar  4 03:55:16 HTTPD: [LOGIN][https][Web] {outcome} ({IP})", year=2026).event_type == EventType.OTHER


@pytest.mark.parametrize("text", ["DNS rebind", "DNS-rebind", "dns-rebind"])
@pytest.mark.parametrize("source", ["dnsmasq", "dnsmasq[123]"])
def test_both_spellings_of_dns_rebinding_are_read(text, source):
    event = parse_line(f"Mar  4 03:55:16 {source}: possible {text} attack detected: nas.example", year=2026)
    assert (event.source, event.event_type) == (source, EventType.DNS_REBIND)


@pytest.mark.parametrize("rest, kind, ip, mac", [
    (f"HTTPD: [LOGIN][https][Web] failed ({IP})", EventType.LOGIN_FAIL, IP, None),
    (f"wlceventd: {DEAUTH}", EventType.DEAUTH, None, MAC),
    ("dnsmasq[123]: possible DNS-rebind attack detected: nas.example", EventType.DNS_REBIND, None, None),
])
def test_lines_exactly_as_the_router_sends_them(rest, kind, ip, mac):
    event = parse_line(f"<12>Mar  4 03:55:16 RT-AX88U-1234 {rest}\n", year=2026)
    assert (event.timestamp, event.router, event.event_type, event.source_ip, event.mac_address) == (
        AT, "RT-AX88U-1234", kind, ip, mac)


_DEAUTH_START = "wlceventd: Deauth_ind AA:BB:CC:DD:EE:FF, status: 0, reason: "


@pytest.mark.parametrize("text", [
    "dnsmasq[1]: " + "DNS-rebind" * 6500,
    "dnsmasq[1]: " + "DNS-rebind" * 3200 + ":" + " " * 32_000,
    _DEAUTH_START + "x" + " " * 64_000 + "x",
    _DEAUTH_START * 1000,
])
def test_a_long_hostile_line_does_not_hold_up_the_daemon(text):
    started = time.perf_counter()
    event = parse_line(f"Mar  4 03:55:10 {text}")
    dns_rebind_name(event.message)
    assert time.perf_counter() - started < 0.1
    assert len(event.raw_line) == MAX_LINE_LENGTH


def test_the_start_of_a_line_that_is_too_long_is_still_read():
    line = "Mar  4 03:55:10 RT-AX88U HTTPD: [LOGIN][https][Web] failed (45.227.253.13) "
    event = parse_line("<13>" + line + "x" * 10_000)
    assert (event.event_type, event.source_ip, event.router) == (EventType.LOGIN_FAIL, "45.227.253.13", "RT-AX88U")


@pytest.mark.parametrize("message, name", [
    ("possible DNS-rebind attack detected: nas.example", "nas.example"),
    ("DNS rebind attack: NAS.Example. (blocked)", "nas.example"),
    ("possible DNS-rebind attack detected", "possible DNS-rebind attack detected"),
    ("possible DNS-rebind attack detected: ", "possible DNS-rebind attack detected: "),
    ("from 10.0.0.1:53: DNS-rebind attack: nas.example", "nas.example"),
])
def test_the_name_in_a_dns_rebind_line(message, name):
    assert dns_rebind_name(message) == name
