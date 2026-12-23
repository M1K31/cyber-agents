"""A stop signal shuts the daemon down cleanly, also where asyncio cannot catch signals."""
from __future__ import annotations

import asyncio
import signal
import sqlite3
import sys
import threading
import time

import pytest

import daemon.aegissiem_daemon as daemon_mod
from daemon import ecosystem_bridge

_SAVED = [getattr(signal, n) for n in ("SIGINT", "SIGTERM", "SIGBREAK", "SIGUSR1") if hasattr(signal, n)]


@pytest.fixture(autouse=True)
def _restore_signal_handlers():
    saved = {sig: signal.getsignal(sig) for sig in _SAVED}
    yield
    for sig, handler in saved.items():
        signal.signal(sig, handler)


@pytest.fixture
def run_and_signal(eco_env, monkeypatch):
    """Run the whole daemon, send it ``sig`` once it is up, and report the outcome.

    The signal is raised on another thread, so it does not wake the event loop.
    That is how a console Ctrl+C behaves on Windows.
    """

    def run(sig, *, windows: bool) -> dict:
        seen = {"hub_stopped": False}
        finished = threading.Event()

        class Database(daemon_mod.Database):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                seen["db"] = self

        def send(before):
            deadline = time.monotonic() + 5
            while signal.getsignal(sig) == before:
                # Without a handler, raising the signal would end the test run.
                if finished.wait(0.01) or time.monotonic() > deadline:
                    return
            if finished.wait(0.1):  # let the daemon go idle
                return
            seen["sent"] = time.monotonic()
            signal.raise_signal(sig)

        async def hub_started(api_port):
            seen["sender"] = threading.Thread(target=send, args=(signal.getsignal(sig),))
            seen["sender"].start()

        async def hub_stopped():
            seen["hub_stopped"] = True

        settings = {"db_path": str(eco_env / "aegissiem.db"), "syslog_mode": "off", "api_port": 0}
        monkeypatch.delenv("AEGISSIEM_PORT", raising=False)
        monkeypatch.delenv("ASUSGUARD_PORT", raising=False)
        monkeypatch.setattr(daemon_mod, "load_config", lambda: settings)
        monkeypatch.setattr(daemon_mod, "write_threat_json", lambda *a, **k: None)
        monkeypatch.setattr(daemon_mod, "Database", Database)
        monkeypatch.setattr(ecosystem_bridge, "start_daemon_hub", hub_started)
        monkeypatch.setattr(ecosystem_bridge, "stop_daemon_hub", hub_stopped)

        async def go():
            if windows:
                def unavailable(*args):
                    raise NotImplementedError

                monkeypatch.setattr(asyncio.get_running_loop(), "add_signal_handler", unavailable)
            await asyncio.wait_for(daemon_mod.run_daemon(), timeout=8)
            seen["stopped"] = time.monotonic()
            finished.set()

        try:
            asyncio.run(go())
        finally:
            finished.set()
            seen["sender"].join()
        return seen

    return run


def _assert_clean_and_prompt(seen):
    assert seen["hub_stopped"]
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        seen["db"].conn.execute("SELECT 1")
    assert seen["stopped"] - seen["sent"] < 3


@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGBREAK"])
def test_clean_shutdown_without_loop_signal_support(run_and_signal, monkeypatch, name):
    # SIGBREAK exists only on Windows; another real signal stands in for it.
    if not hasattr(signal, "SIGBREAK"):
        monkeypatch.setattr(signal, "SIGBREAK", signal.SIGUSR1, raising=False)
    _assert_clean_and_prompt(run_and_signal(getattr(signal, name), windows=True))


@pytest.mark.skipif(sys.platform == "win32", reason="asyncio cannot catch signals on Windows")
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_clean_shutdown_with_loop_signal_support(run_and_signal, sig):
    _assert_clean_and_prompt(run_and_signal(sig, windows=False))
