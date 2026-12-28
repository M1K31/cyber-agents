"""A damaged second-factor file is refused with a clear message, never read as empty."""
from __future__ import annotations

import asyncio

from aiohttp.test_utils import TestClient, TestServer

from daemon.aegissiem_daemon import create_api
from daemon.db import Database
from daemon.ecosystem_bridge import get_step_up_auth
from daemon.response import ResponsePipeline


def test_a_damaged_store_is_refused_and_freeze_still_works(eco_env):
    store = get_step_up_auth().store_path
    assert eco_env in store.parents  # never the real file
    store.parent.mkdir(parents=True, exist_ok=True)
    store.write_text("{damaged")
    db = Database(str(eco_env / "aegissiem.db"))
    app = create_api(db, ResponsePipeline(db=db))

    async def scenario():
        async with TestClient(TestServer(app)) as client:
            for path in ("/api/auth/step-up/totp/enroll", "/api/auth/step-up/totp/verify", "/api/policy/resume"):
                answer = await client.post(path, json={"operator_id": "admin", "totp_code": "123456"})
                assert answer.status == 503, (path, await answer.text())
                detail = (await answer.json())["detail"]
                assert "damaged" in detail and "backup" in detail
                assert str(store) not in detail
            assert store.read_text() == "{damaged"

            # Moving a file away that is only unreadable would throw good credentials away.
            store.unlink()
            store.mkdir()
            answer = await client.post("/api/auth/step-up/totp/enroll", json={"operator_id": "admin"})
            assert answer.status == 503, await answer.text()
            detail = (await answer.json())["detail"]
            assert "Try again" in detail and "move it away" not in detail

            # A code sent along with an emergency Freeze must not stop it.
            answer = await client.post("/api/policy/freeze", json={"totp_code": "123456"})
            assert answer.status == 200, await answer.text()
            assert (await (await client.get("/api/policy/state")).json())["frozen"] is True

    try:
        asyncio.run(scenario())
    finally:
        db.close()
