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
    """Run the whole daemon, send it ``sig`` once its API is up, and report the outcome.

    With ``hub_connects=False`` the hub connection never completes, so the signal
    arrives while the daemon is still waiting for it.

    The signal is raised on another thread, so it does not wake the event loop.
    That is how a console Ctrl+C behaves on Windows.
    """

    def run(sig, *, windows: bool, hub_connects: bool = True) -> dict:
        seen = {"hub_stopped": False}
        finished = threading.Event()

        class Database(daemon_mod.Database):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                seen["db"] = self

        class Runner(daemon_mod.web.AppRunner):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                seen["runner"] = self

        def send():
            deadline = time.monotonic() + 5
            while signal.getsignal(sig) == seen["handler_before"]:
                # Without a handler, raising the signal would end the test run.
                if finished.wait(0.01) or time.monotonic() > deadline:
                    return
            if finished.wait(0.1):  # let the daemon go idle
                return
            seen["sent"] = time.monotonic()
            signal.raise_signal(sig)

        async def hub_started(api_port):
            assert seen["runner"].addresses
            seen["sender"] = threading.Thread(target=send)
            seen["sender"].start()
            if not hub_connects:
                await asyncio.Event().wait()

        async def hub_stopped():
            seen["hub_stopped"] = True

        settings = {"db_path": str(eco_env / "aegissiem.db"), "syslog_mode": "off", "api_port": 0}
        monkeypatch.delenv("AEGISSIEM_PORT", raising=False)
        monkeypatch.delenv("ASUSGUARD_PORT", raising=False)
        monkeypatch.setattr(daemon_mod, "load_config", lambda: settings)
        monkeypatch.setattr(daemon_mod, "write_threat_json", lambda *a, **k: None)
        monkeypatch.setattr(daemon_mod, "Database", Database)
        monkeypatch.setattr(daemon_mod.web, "AppRunner", Runner)
        monkeypatch.setattr(ecosystem_bridge, "start_daemon_hub", hub_started)
        monkeypatch.setattr(ecosystem_bridge, "stop_daemon_hub", hub_stopped)

        async def go():
            if windows:
                def unavailable(*args):
                    raise NotImplementedError

                monkeypatch.setattr(asyncio.get_running_loop(), "add_signal_handler", unavailable)
            seen["handler_before"] = signal.getsignal(sig)
            await asyncio.wait_for(daemon_mod.run_daemon(), timeout=5)
            seen["stopped"] = time.monotonic()
            finished.set()
            await asyncio.sleep(0.05)  # let cancelled tasks finish
            seen["tasks_left"] = asyncio.all_tasks() - {asyncio.current_task()}

        try:
            asyncio.run(go())
        finally:
            finished.set()
            seen["sender"].join()
        return seen

    return run


def _assert_clean_and_prompt(seen):
    assert seen["hub_stopped"]
    assert seen["runner"].addresses == []
    assert seen["tasks_left"] == set()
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


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize(
    "windows",
    [
        True,
        pytest.param(
            False,
            marks=pytest.mark.skipif(sys.platform == "win32", reason="asyncio cannot catch signals on Windows"),
        ),
    ],
)
def test_clean_shutdown_while_the_hub_is_still_connecting(run_and_signal, sig, windows):
    _assert_clean_and_prompt(run_and_signal(sig, windows=windows, hub_connects=False))


def test_an_interrupted_hub_start_leaves_nothing_running(monkeypatch):
    """Including a hub process this daemon had launched but not yet seen healthy."""
    ecosystem_bridge._ensure_ecosystem_paths()
    import ecosystem_hub

    calls = []

    class Hub:
        def __init__(self, **kwargs):
            pass

        async def start(self):
            calls.append("start")
            await asyncio.Event().wait()

        async def stop(self):
            calls.append("stop")

        def _terminate_sidecar(self):
            calls.append("terminate_sidecar")

    monkeypatch.setattr(ecosystem_hub, "HubRuntime", Hub)
    monkeypatch.setattr(ecosystem_bridge, "_active_hub", None)

    async def go():
        task = asyncio.create_task(ecosystem_bridge.start_daemon_hub(0))
        while not calls:
            await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(go())
    assert calls == ["start", "stop", "terminate_sidecar"]
    assert ecosystem_bridge._active_hub is None
