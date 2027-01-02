"""File-mode syslog: every line reaches the database, on the event-loop thread."""
from __future__ import annotations

import asyncio
import os
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("watchdog")
from watchdog.events import FileCreatedEvent, FileModifiedEvent, FileMovedEvent
from watchdog.observers import Observer

from daemon.aegissiem_daemon import SyslogFileHandler, SyslogUDPProtocol
from daemon.db import Database
from daemon.detection import DetectionEngine

ATTACKER = "45.227.253.13"


def _line(n: int, message: str | None = None) -> str:
    message = message or f"HTTPD: [LOGIN][https][Web] fail ({ATTACKER})"
    return f"Mar  4 03:55:{n:02d} router: {message}\n"


class _RecordingPipeline:
    def __init__(self):
        self.threats = []
        self.threads = []

    async def handle_threat(self, threat):
        self.threats.append(threat)
        self.threads.append(threading.get_ident())


def _seconds_seen(db: Database) -> list[str]:
    rows = db.conn.execute("SELECT timestamp FROM log_events ORDER BY id").fetchall()
    return [row[0][-2:] for row in rows]


async def _wait_for(condition, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition() and time.monotonic() < deadline:
        await asyncio.sleep(0.01)


async def _from_watcher_thread(handler, event) -> None:
    """Deliver an event the way the observer does: from another thread."""
    errors = []

    def deliver():
        try:
            handler.dispatch(event)
        except Exception as exc:  # would kill the observer thread
            errors.append(exc)

    thread = threading.Thread(target=deliver)
    thread.start()
    thread.join()
    await asyncio.sleep(0)
    assert errors == []


def _run(tmp_path: Path, scenario, *, initial: str | None = ""):
    """Run ``scenario(handler, log, db, pipeline)`` against a real database."""
    log = tmp_path / "syslog"
    if initial is not None:
        log.write_text(initial)

    async def go():
        db = Database(tmp_path / "test.db")
        try:
            pipeline = _RecordingPipeline()
            handler = SyslogFileHandler(DetectionEngine(db), pipeline, asyncio.get_running_loop())
            handler.set_file(str(log))
            await scenario(handler, log, db, pipeline)
        finally:
            db.close()

    asyncio.run(go())


def _append(log: Path, text: str) -> None:
    with open(log, "a") as f:
        f.write(text)


def test_appended_lines_are_stored_and_raise_threats_on_the_loop_thread(tmp_path):
    async def scenario(handler, log, db, pipeline):
        _append(log, "".join(_line(n) for n in range(5)))
        await _from_watcher_thread(handler, FileModifiedEvent(str(log)))
        await _wait_for(lambda: pipeline.threats)
        assert _seconds_seen(db) == ["00", "01", "02", "03", "04"]
        assert [t.threat_type for t in pipeline.threats] == ["brute_force_burst"]
        assert pipeline.threads == [threading.get_ident()]

    _run(tmp_path, scenario)


def test_reading_continues_after_the_file_is_truncated(tmp_path):
    async def scenario(handler, log, db, pipeline):
        log.write_text(_line(7))
        await _from_watcher_thread(handler, FileModifiedEvent(str(log)))
        assert _seconds_seen(db) == ["07"]

    _run(tmp_path, scenario, initial=_line(1) * 20)


def test_reading_continues_when_the_rotated_file_is_already_longer(tmp_path):
    async def scenario(handler, log, db, pipeline):
        os.rename(log, tmp_path / "syslog.1")
        log.write_text(_line(7) + _line(8) + _line(9))
        await _from_watcher_thread(handler, FileModifiedEvent(str(log)))
        assert _seconds_seen(db) == ["07", "08", "09"]

    _run(tmp_path, scenario, initial=_line(1))


@pytest.mark.parametrize("kind", ["created", "moved"])
def test_a_file_that_appears_in_place_is_read(tmp_path, kind):
    async def scenario(handler, log, db, pipeline):
        log.write_text(_line(7))
        event = (
            FileCreatedEvent(str(log))
            if kind == "created"
            else FileMovedEvent(str(tmp_path / "syslog.new"), str(log))
        )
        await _from_watcher_thread(handler, event)
        assert _seconds_seen(db) == ["07"]

    _run(tmp_path, scenario, initial=None)


def test_a_half_written_line_waits_for_its_end(tmp_path):
    async def scenario(handler, log, db, pipeline):
        whole = _line(7)
        _append(log, whole[:30])
        await _from_watcher_thread(handler, FileModifiedEvent(str(log)))
        assert _seconds_seen(db) == []
        _append(log, whole[30:])
        await _from_watcher_thread(handler, FileModifiedEvent(str(log)))
        assert _seconds_seen(db) == ["07"]

    _run(tmp_path, scenario)


def test_bytes_that_are_not_utf8_do_not_stop_reading(tmp_path):
    async def scenario(handler, log, db, pipeline):
        with open(log, "ab") as f:
            f.write(b"Mar  4 03:55:06 router: caf\xe9\n" + _line(7).encode())
        await _from_watcher_thread(handler, FileModifiedEvent(str(log)))
        assert _seconds_seen(db) == ["06", "07"]

    _run(tmp_path, scenario)


def test_only_a_newline_ends_a_line(tmp_path):
    """Other separators in a message must not let it forge a second log line."""
    async def scenario(handler, log, db, pipeline):
        with open(log, "ab") as f:
            f.write(_line(6).rstrip("\n").encode() + "\u2028".encode() + _line(7).encode())
        await _from_watcher_thread(handler, FileModifiedEvent(str(log)))
        assert _seconds_seen(db) == ["06"]

    _run(tmp_path, scenario)


def test_one_failing_line_does_not_drop_the_lines_after_it(tmp_path, monkeypatch):
    async def scenario(handler, log, db, pipeline):
        real = handler.engine.process_event

        def flaky(event):
            if event.timestamp.second == 6:
                raise RuntimeError("detector failed")
            return real(event)

        monkeypatch.setattr(handler.engine, "process_event", flaky)
        _append(log, _line(6) + _line(7))
        await _from_watcher_thread(handler, FileModifiedEvent(str(log)))
        assert _seconds_seen(db) == ["06", "07"]

    _run(tmp_path, scenario)


def test_other_files_in_the_folder_are_ignored(tmp_path):
    async def scenario(handler, log, db, pipeline):
        _append(log, _line(7))
        await _from_watcher_thread(handler, FileModifiedEvent(str(tmp_path / "other.log")))
        assert _seconds_seen(db) == []

    _run(tmp_path, scenario)


def test_real_watcher_follows_a_symlinked_folder_through_rotation(tmp_path):
    """macOS reports /var/log/... as /private/var/log/..., so compare by name."""
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)

    async def scenario(handler, log, db, pipeline):
        observer = Observer()
        observer.schedule(handler, os.path.realpath(log.parent), recursive=False)
        observer.start()
        try:
            _append(log, _line(6))
            await _wait_for(lambda: "06" in _seconds_seen(db))
            os.rename(log, log.with_name("syslog.1"))
            log.write_text(_line(7))
            await _wait_for(lambda: "07" in _seconds_seen(db))
            _append(log, _line(8))
            await _wait_for(lambda: "08" in _seconds_seen(db))
            assert observer.is_alive()
        finally:
            observer.stop()
            observer.join()
        assert _seconds_seen(db) == ["06", "07", "08"]

    _run(link, scenario)


def test_udp_datagrams_are_stored_and_raise_threats(tmp_path):
    async def scenario(handler, log, db, pipeline):
        protocol = SyslogUDPProtocol(handler.engine, pipeline)
        for n in range(5):
            protocol.datagram_received(_line(n).encode(), ("192.168.1.1", 514))
        await asyncio.sleep(0)
        assert len(_seconds_seen(db)) == 5
        assert [t.threat_type for t in pipeline.threats] == ["brute_force_burst"]

    _run(tmp_path, scenario)
