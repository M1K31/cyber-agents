"""GeoIP lookups can be turned on and off from the dashboard, with step-up."""
from __future__ import annotations

import asyncio
import stat
import time
from pathlib import Path

import pytest
import yaml
from aiohttp.test_utils import TestClient, TestServer

from daemon.aegissiem_daemon import create_api, resolve_geoip_lookup, save_geoip_lookup
from daemon.db import Database
from daemon.response import ResponsePipeline

SETTING = "/api/settings/geoip"
REPO = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _no_env_setting(monkeypatch):
    monkeypatch.delenv("AEGISSIEM_GEOIP_LOOKUP", raising=False)


def _run(eco_env, scenario, *, geoip: bool = False):
    """Run ``scenario(client, pipeline, code)``; ``code()`` is a fresh TOTP code."""
    from ecosystem_policy import compute_totp

    db = Database(str(eco_env / "aegissiem.db"))
    pipeline = ResponsePipeline(db=db, geoip_lookup=geoip)

    async def go():
        async with TestClient(TestServer(create_api(db, pipeline))) as client:
            resp = await client.post("/api/auth/step-up/totp/enroll", json={"operator_id": "admin"})
            secret = (await resp.json())["secret"]
            windows = iter(range(2))  # a code works once, so step to the next window
            await scenario(client, pipeline, lambda: compute_totp(secret, timestamp=time.time() + 30 * next(windows)))

    try:
        asyncio.run(go())
    finally:
        db.close()


def test_it_is_off_until_turned_on_and_applies_without_a_restart(eco_env):
    config = eco_env / "config.yml"

    async def scenario(client, pipeline, code):
        assert await (await client.get(SETTING)).json() == {"enabled": False, "locked_by_env": False}

        resp = await client.post(SETTING, json={"enabled": True, "totp_code": code()})
        assert (resp.status, await resp.json()) == (200, {"enabled": True, "locked_by_env": False})
        assert pipeline.geoip_lookup is True
        assert resolve_geoip_lookup(yaml.safe_load(config.read_text())) is True
        assert (await (await client.get(SETTING)).json())["enabled"] is True

        resp = await client.post(SETTING, json={"enabled": False, "totp_code": code()})
        assert resp.status == 200
        assert pipeline.geoip_lookup is False
        assert resolve_geoip_lookup(yaml.safe_load(config.read_text())) is False

    _run(eco_env, scenario)


@pytest.mark.parametrize("extra", [{}, {"totp_code": "000000"}])
def test_it_does_not_change_without_a_valid_code(eco_env, extra):
    async def scenario(client, pipeline, code):
        resp = await client.post(SETTING, json={"enabled": True, **extra})
        assert resp.status == 401
        assert pipeline.geoip_lookup is False
        assert not (eco_env / "config.yml").exists()

    _run(eco_env, scenario)


def test_a_cross_site_page_cannot_change_it(eco_env):
    async def scenario(client, pipeline, code):
        resp = await client.post(
            SETTING, json={"enabled": True, "totp_code": code()}, headers={"Sec-Fetch-Site": "cross-site"}
        )
        assert resp.status == 403
        assert pipeline.geoip_lookup is False

    _run(eco_env, scenario)


@pytest.mark.parametrize("value", ["true", 1, None])
def test_only_true_or_false_is_accepted(eco_env, value):
    async def scenario(client, pipeline, code):
        resp = await client.post(SETTING, json={"enabled": value, "totp_code": code()})
        assert resp.status == 400
        assert pipeline.geoip_lookup is False

    _run(eco_env, scenario)


def test_the_environment_variable_locks_it(eco_env, monkeypatch):
    monkeypatch.setenv("AEGISSIEM_GEOIP_LOOKUP", "1")

    async def scenario(client, pipeline, code):
        assert await (await client.get(SETTING)).json() == {"enabled": True, "locked_by_env": True}
        resp = await client.post(SETTING, json={"enabled": False, "totp_code": code()})
        assert resp.status == 409
        assert "AEGISSIEM_GEOIP_LOOKUP" in (await resp.json())["detail"]
        assert pipeline.geoip_lookup is True

    _run(eco_env, scenario, geoip=True)


def test_nothing_changes_when_the_file_cannot_be_saved(eco_env):
    (eco_env / "config.yml").write_text("router_host: [unclosed\n")

    async def scenario(client, pipeline, code):
        resp = await client.post(SETTING, json={"enabled": True, "totp_code": code()})
        assert resp.status == 500
        assert "config.yml" in (await resp.json())["detail"]
        assert pipeline.geoip_lookup is False

    _run(eco_env, scenario)
    assert (eco_env / "config.yml").read_text() == "router_host: [unclosed\n"


# ── Saving to config.yml ────────────────────────────────────────────


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("", "geoip_lookup: true\n"),
        ("# mine\nrouter_host: 192.168.1.1", "# mine\nrouter_host: 192.168.1.1\ngeoip_lookup: true\n"),
        ("geoip_lookup: false  # privacy\napi_port: 8088\n", "geoip_lookup: true  # privacy\napi_port: 8088\n"),
        ("# geoip_lookup: false\n", "# geoip_lookup: false\ngeoip_lookup: true\n"),
        ("other:\n  geoip_lookup: false\n", "other:\n  geoip_lookup: false\ngeoip_lookup: true\n"),
        # Windows line endings, replacing the line and adding it
        ("a: 1\r\ngeoip_lookup: false\r\nb: 2\r\n", "a: 1\r\ngeoip_lookup: true\r\nb: 2\r\n"),
        ("geoip_lookup: false  # why\r\nb: 2\r\n", "geoip_lookup: true  # why\r\nb: 2\r\n"),
        ("a: 1\r\nb: 2", "a: 1\r\nb: 2\r\ngeoip_lookup: true\r\n"),
    ],
)
def test_saving_changes_only_its_own_line(tmp_path, before, after):
    path = tmp_path / "config.yml"
    path.write_bytes(before.encode())  # bytes, as text mode hides line endings
    save_geoip_lookup(True, path)
    assert path.read_bytes() == after.encode()


def test_saving_keeps_permissions_and_symlinks(tmp_path):
    real = tmp_path / "real.yml"
    real.write_text("slack_webhook: secret\n")
    real.chmod(0o640)
    link = tmp_path / "config.yml"
    link.symlink_to(real)
    save_geoip_lookup(True, link)
    assert link.is_symlink()
    assert "geoip_lookup: true" in real.read_text()
    assert stat.S_IMODE(real.stat().st_mode) == 0o640
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.yml", "real.yml"]


def test_a_new_file_is_private_to_its_owner(tmp_path):
    path = tmp_path / "new" / "config.yml"
    save_geoip_lookup(True, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("text", ["- a list\n", "{api_port: 8088}\n", "a: [unclosed\n"])
def test_a_file_it_cannot_edit_safely_is_left_alone(tmp_path, text):
    path = tmp_path / "config.yml"
    path.write_text(text)
    with pytest.raises(ValueError):
        save_geoip_lookup(True, path)
    assert path.read_text() == text


# ── Dashboard ───────────────────────────────────────────────────────


def test_the_dashboard_says_what_the_switch_sends():
    html = (REPO / "dashboard" / "index.html").read_text()
    row = html[html.index('id="geoip-setting"') : html.index('id="profiles-table"')]
    assert 'role="switch"' in row
    assert "ip-api.com" in row and "unencrypted" in row
