"""2FA codes work on a machine where nothing has created the shared ecosystem secret yet."""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import stat
import time
from pathlib import Path

import pytest
from aiohttp import ClientSession
from aiohttp.test_utils import TestClient, TestServer

import daemon.aegissiem_daemon as daemon_mod
from daemon import ecosystem_bridge
from daemon.db import Database
from daemon.response import ResponsePipeline

ENROLL = "/api/auth/step-up/totp/enroll"
VERIFY = "/api/auth/step-up/totp/verify"
GEOIP = "/api/settings/geoip"


@pytest.fixture
def secret_file(eco_env, monkeypatch) -> Path:
    """Where the secret belongs on this fresh machine. There is none yet."""
    for name in ("ECOSYSTEM_HMAC_SECRET", "AEGISSIEM_GEOIP_LOOKUP", "AEGISSIEM_PORT", "ASUSGUARD_PORT",
                 "AEGISSIEM_API_HOST", "ECOSYSTEM_MODE", "ECOSYSTEM_BIND_HOST"):
        monkeypatch.delenv(name, raising=False)
    return Path(os.environ["ECOSYSTEM_SECRET_FILE"])


@pytest.fixture
def unwritable(secret_file) -> Path:
    secret_file.parent.write_text("a file where the folder should be")
    return secret_file


def _code(secret: str, window: int = 0) -> str:
    from ecosystem_policy import compute_totp

    return compute_totp(secret, timestamp=time.time() + 30 * window)


async def _post(client, path, **body):
    async with client.post(path, json=body) as resp:
        return resp.status, await resp.json()


def _run_daemon(eco_env, monkeypatch, scenario, **extra_settings):
    """Start the whole daemon on a free port, run ``scenario(client)`` against it, and stop it."""
    handlers = {}
    runners = []

    class Runner(daemon_mod.web.AppRunner):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            runners.append(self)

    async def hub_started(api_port):
        port = runners[0].addresses[0][1]
        try:
            async with ClientSession(f"http://127.0.0.1:{port}") as client:
                await scenario(client)
            done.append(True)
        finally:
            handlers[signal.SIGTERM]()

    done = []
    settings = {"db_path": str(eco_env / "aegissiem.db"), "syslog_mode": "off", "api_port": 0,
                **extra_settings}
    monkeypatch.setattr(daemon_mod, "load_config", lambda: settings)
    monkeypatch.setattr(daemon_mod, "write_threat_json", lambda *a, **k: None)
    monkeypatch.setattr(daemon_mod.web, "AppRunner", Runner)
    monkeypatch.setattr(ecosystem_bridge, "start_daemon_hub", hub_started)

    async def go():
        monkeypatch.setattr(asyncio.get_running_loop(), "add_signal_handler", handlers.__setitem__)
        await asyncio.wait_for(daemon_mod.run_daemon(), timeout=5)

    asyncio.run(go())
    assert done, "the scenario did not finish"


def _run_api(eco_env, scenario):
    """Run ``scenario(client, pipeline)`` against the API alone, which creates no secret."""
    db = Database(str(eco_env / "aegissiem.db"))
    pipeline = ResponsePipeline(db=db)

    async def go():
        async with TestClient(TestServer(daemon_mod.create_api(db, pipeline))) as client:
            await scenario(client, pipeline)

    try:
        asyncio.run(go())
    finally:
        db.close()


# ── First start ─────────────────────────────────────────────────────


def test_codes_work_on_a_fresh_machine(eco_env, secret_file, monkeypatch):
    async def scenario(client):
        status, enrolled = await _post(client, ENROLL)
        assert status == 200
        status, body = await _post(client, VERIFY, totp_code=_code(enrolled["secret"]))
        assert status == 200, body
        status, body = await _post(client, GEOIP, enabled=True, totp_code=_code(enrolled["secret"], 1))
        assert (status, body["enabled"]) == (200, True)

    _run_daemon(eco_env, monkeypatch, scenario)
    assert secret_file.read_text().startswith("ECOSYSTEM_HMAC_SECRET=")


def test_the_daemon_runs_and_explains_when_the_secret_cannot_be_created(eco_env, unwritable, monkeypatch, caplog):
    async def scenario(client):
        _, enrolled = await _post(client, ENROLL)
        status, body = await _post(client, VERIFY, totp_code=_code(enrolled["secret"]))
        assert status == 503
        assert "secret" in body["detail"]

    with caplog.at_level(logging.WARNING, logger="aegissiem"):
        _run_daemon(eco_env, monkeypatch, scenario)
    assert any("shared secret" in r.getMessage() for r in caplog.records)


# ── Creating the secret ─────────────────────────────────────────────


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_only_the_owner_can_ever_read_the_new_secret(secret_file, monkeypatch):
    # Without the later chmod, what is left is the mode the file was created with.
    monkeypatch.setattr(Path, "chmod", lambda *a, **k: None)
    before = os.umask(0o022)
    try:
        daemon_mod.ensure_shared_secret()
        assert os.umask(0o022) == 0o022  # put back afterwards
    finally:
        os.umask(before)
    assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "content",
    [
        b"ECOSYSTEM_HMAC_SECRET=already-here\n",
        "ECOSYSTEM_HMAC_SECRET=already-here\n".encode("utf-16"),  # as saved by Windows PowerShell
        b"# mine\nOTHER=1\n",
        b"",
    ],
    ids=["good", "utf-16", "no secret in it", "empty"],
)
def test_an_existing_file_is_never_changed(secret_file, content):
    secret_file.parent.mkdir()
    secret_file.write_bytes(content)
    daemon_mod.ensure_shared_secret()
    assert secret_file.read_bytes() == content


def test_a_refused_environment_value_does_not_replace_the_file(secret_file, monkeypatch, caplog):
    from ecosystem_auth.tokens import DEFAULT_DEV_SECRET

    monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", DEFAULT_DEV_SECRET)
    daemon_mod.ensure_shared_secret()
    assert not secret_file.exists()
    assert "ECOSYSTEM_HMAC_SECRET" in caplog.text


def test_an_older_ecosystem_auth_is_only_a_warning(secret_file, monkeypatch, caplog):
    from ecosystem_auth import tokens

    monkeypatch.delattr(tokens, "ensure_ecosystem_secret")
    daemon_mod.ensure_shared_secret()
    assert "shared secret" in caplog.text


# ── The API without a secret ────────────────────────────────────────


def test_a_code_is_not_used_up_while_there_is_no_secret(eco_env, secret_file, monkeypatch):
    async def scenario(client, pipeline):
        _, enrolled = await _post(client, ENROLL)
        code = _code(enrolled["secret"])
        for path, body in ((VERIFY, {}), (GEOIP, {"enabled": True})):
            status, answer = await _post(client, path, totp_code=code, **body)
            assert status == 503, path
            assert "secret" in answer["detail"]
        assert pipeline.geoip_lookup is False

        monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", "set-up-later-0123456789abcdef")
        assert (await _post(client, VERIFY, totp_code=code))[0] == 200

    _run_api(eco_env, scenario)


def test_a_token_cannot_be_checked_without_a_secret(eco_env, secret_file):
    async def scenario(client, pipeline):
        status, _ = await _post(client, "/api/policy/resume", step_up_token="some.token")
        assert status == 503

    _run_api(eco_env, scenario)


def test_a_request_without_a_code_is_still_just_unauthorized(eco_env, secret_file):
    async def scenario(client, pipeline):
        assert (await _post(client, GEOIP, enabled=True))[0] == 401

    _run_api(eco_env, scenario)


def test_freeze_on_the_daemon_host_never_needs_the_secret(eco_env, secret_file):
    # The dashboard sends whatever is in the code field along with Freeze.
    async def scenario(client, pipeline):
        status, _ = await _post(client, "/api/policy/freeze", totp_code="123456")
        assert status == 200

    _run_api(eco_env, scenario)
