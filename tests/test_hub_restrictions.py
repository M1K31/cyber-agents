"""The Hub's "Restrictions: Off" does not change the daemon, and the Hub is told so."""
from __future__ import annotations

import asyncio
import os

import pytest
from aiohttp.test_utils import TestClient, TestServer
from ecosystem_auth.tokens import sign_request

from daemon.aegissiem_daemon import create_api
from daemon.db import Database
from daemon.response import ResponsePipeline


def _off(engine) -> None:
    engine.activate_restrictions_off(
        issued_by="admin", auth_method="totp", reason="local test",
        apps=["aegissiem_daemon"], devices=["local"], action_classes=["contain"],
    )


def _send(eco_env, data, *, signed=True, locally_off=False):
    """The daemon's answer to the Hub's message, and whether its own rules changed."""
    db = Database(str(eco_env / "aegissiem.db"))
    pipeline = ResponsePipeline(db=db)
    engine = pipeline.policy_engine
    if locally_off:
        _off(engine)
    before = engine.export_state()
    payload = {"schema_version": 2, "type": "policy.restrictions_changed", "source": "registry", "data": data}
    secret = os.environ["ECOSYSTEM_HMAC_SECRET"]
    headers = sign_request("POST", "/ecosystem/events", secret, body=payload) if signed else {}

    async def go():
        async with TestClient(TestServer(create_api(db, pipeline))) as client:
            response = await client.post("/ecosystem/events", json=payload, headers=headers)
            return response.status, await response.json()

    status, body = asyncio.run(go())
    assert engine.export_state() == before
    return status, body


def test_the_hub_is_told_that_its_override_was_not_applied(eco_env):
    override = {"scope": {"apps": ["aegissiem_daemon"], "devices": ["local"], "action_classes": ["contain"]}}
    status, body = _send(eco_env, {"restrictions": "off_scoped", "active_override": override})
    assert (status, body["status"]) == (409, "not_applied")  # the Hub counts any answer below 400 as applied


@pytest.mark.parametrize("locally_off, expected", [(False, 200), (True, 409)])
def test_restrictions_on_is_confirmed_only_when_it_is_true_here(eco_env, locally_off, expected):
    assert _send(eco_env, {"restrictions": "on"}, locally_off=locally_off)[0] == expected


@pytest.mark.parametrize("data", [{}, None, ["on"], {"restrictions": None}])
def test_an_unclear_message_is_not_confirmed(eco_env, data):
    assert _send(eco_env, data)[0] == 409


def test_an_unsigned_message_is_rejected(eco_env):
    assert _send(eco_env, {"restrictions": "on"}, signed=False)[0] == 401
