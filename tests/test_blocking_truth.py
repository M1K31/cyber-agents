"""A block is reported as done only when the router enforces it, and approvals are carried out."""
import asyncio
import importlib.util
import os
import stat
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from aiohttp.test_utils import TestClient, TestServer

from daemon import response, router_ssh
from daemon.aegissiem_daemon import _is_known_host, create_api
from daemon.db import Database
from daemon.models import BlockedIP, EscalationLevel, Severity, ThreatEvent, ThreatStatus
from daemon.response import ResponsePipeline

IP = "198.51.100.42"


@pytest.fixture
def db(eco_env):
    database = Database(str(eco_env / "aegissiem.db"))
    yield database
    database.close()


def add_threat(db, ip=IP):
    return db.insert_threat(
        ThreatEvent(
            timestamp=datetime.utcnow(),
            threat_type="port_scan",
            source_ip=ip,
            severity=Severity.HIGH,
            auto_block_at=datetime.utcnow() - timedelta(minutes=1),
        )
    )


def decide(result, async_approval=False):
    return lambda *a, **k: SimpleNamespace(
        result=result, reason="", async_approval=async_approval, on_deny="revert", ttl_seconds=None
    )


@pytest.fixture
def router(monkeypatch):
    """A router that holds rules in a set, and can be restarted or switched off."""
    state = SimpleNamespace(rules=set(), up=True)

    async def block(ip, *a):
        if state.up:
            state.rules.add(ip)
        return state.up

    async def unblock(ip, *a):
        if state.up:
            state.rules.discard(ip)
        return state.up

    async def missing(ips, *a):
        return [ip for ip in ips if ip not in state.rules] if state.up else None

    monkeypatch.setattr(response, "block_ip", block)
    monkeypatch.setattr(response, "unblock_ip", unblock)
    monkeypatch.setattr(response, "missing_rules", missing)
    return state


def test_without_a_router_nothing_is_called_blocked(db):
    pipeline = ResponsePipeline(db=db)
    threat_id = add_threat(db)

    async def scenario():
        async with TestClient(TestServer(create_api(db, pipeline))) as client:
            assert await pipeline.block_threat(threat_id) == "recorded_only"
            status = await (await client.get("/api/status")).json()
            rows = await (await client.get("/api/blocked")).json()
        return status, rows

    status, rows = asyncio.run(scenario())
    assert (status["blocked_ips"], status["recorded_only"], status["router_configured"]) == (0, 1, False)
    assert [(r["ip"], r["enforced"]) for r in rows] == [(IP, False)]


def test_an_approved_block_is_applied_and_not_asked_again(db, router, monkeypatch):
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    monkeypatch.setattr(pipeline, "_decide", decide("require_approval"))
    threat_id = add_threat(db)

    assert asyncio.run(pipeline.block_threat(threat_id)) == "pending_approval"
    assert asyncio.run(pipeline.block_threat(threat_id)) == "pending_approval"
    (approval,) = db.get_pending_approvals()
    assert approval.threat_id == threat_id
    assert router.rules == set()

    assert pipeline.approval_manager.approve(approval.id)
    assert asyncio.run(pipeline.carry_out(approval.id)) == "blocked"
    assert router.rules == {IP}
    assert db.get_threat(threat_id).status == ThreatStatus.blocked
    assert db.get_pending_approvals() == []


def test_an_approval_does_not_claim_success_when_the_router_is_down(db, router, monkeypatch):
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    monkeypatch.setattr(pipeline, "_decide", decide("require_approval"))
    threat_id = add_threat(db)
    asyncio.run(pipeline.block_threat(threat_id))
    (approval,) = db.get_pending_approvals()
    pipeline.approval_manager.approve(approval.id)
    router.up = False
    assert asyncio.run(pipeline.carry_out(approval.id)) == "failed"
    assert db.get_threat(threat_id).status == ThreatStatus.open


def test_an_old_approval_blocks_again_after_an_unblock(db, router, monkeypatch):
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    monkeypatch.setattr(pipeline, "_decide", decide("require_approval"))
    threat_id = add_threat(db)
    asyncio.run(pipeline.block_threat(threat_id))
    (approval,) = db.get_pending_approvals()
    pipeline.approval_manager.approve(approval.id)
    assert asyncio.run(pipeline.carry_out(approval.id)) == "blocked"
    assert asyncio.run(pipeline.unblock(IP))
    assert router.rules == set()
    assert asyncio.run(pipeline.carry_out(approval.id)) == "blocked"
    assert router.rules == {IP}


def test_an_approval_enforces_a_block_that_was_only_recorded(db, router, monkeypatch):
    pipeline = ResponsePipeline(db=db)
    threat_id = add_threat(db)
    monkeypatch.setattr(pipeline, "_decide", decide("require_approval"))
    asyncio.run(pipeline.block_threat(threat_id))
    (approval,) = db.get_pending_approvals()
    pipeline.approval_manager.approve(approval.id)
    assert asyncio.run(pipeline.carry_out(approval.id)) == "recorded_only"
    assert asyncio.run(pipeline.carry_out(approval.id)) == "recorded_only"
    pipeline.router_host = "192.0.2.1"
    assert asyncio.run(pipeline.carry_out(approval.id)) == "blocked"
    assert [b.router_name for b in db.get_blocked_ips()] == ["192.0.2.1"]


@pytest.mark.parametrize("same_threat", [True, False])
@pytest.mark.parametrize("approved_first", [True, False])
@pytest.mark.parametrize("restart", [True, False])
def test_an_approved_block_outlives_a_provisional_one(db, router, monkeypatch, same_threat, approved_first, restart):
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    wanted = add_threat(db)
    monkeypatch.setattr(pipeline, "_decide", decide("require_approval"))
    asyncio.run(pipeline.block_threat(wanted))
    (approval,) = db.get_pending_approvals()
    pipeline.approval_manager.approve(approval.id)
    provisional = wanted if same_threat else add_threat(db)

    def approve():
        assert asyncio.run(pipeline.carry_out(approval.id)) == "blocked"

    def block_for_a_while():
        monkeypatch.setattr(pipeline, "_decide", decide("allow_and_notify", async_approval=True))
        assert asyncio.run(pipeline.block_threat(provisional)) == "blocked"

    for step in (approve, block_for_a_while) if approved_first else (block_for_a_while, approve):
        step()
    if restart:
        pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    pipeline._revert_provisional_containment({"revert_plan": {"unblock_ip": IP, "threat_id": provisional}})
    asyncio.run(pipeline._retry_pending_reverts())
    assert router.rules == {IP}
    assert [b.blocked_by for b in db.get_blocked_ips()] == ["approval"]
    assert db.get_threat(wanted).status == ThreatStatus.blocked


@pytest.mark.parametrize("with_router", [True, False])
def test_a_confirmed_block_outlives_a_later_provisional_one(
    db: Database, router: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, with_router: bool
) -> None:
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1" if with_router else "")
    monkeypatch.setattr(pipeline, "_decide", decide("allow_and_notify", async_approval=True))
    asyncio.run(pipeline.block_threat(add_threat(db)))
    (approval,) = db.get_pending_approvals()
    assert pipeline.approval_manager.approve(approval.id)
    assert asyncio.run(pipeline.carry_out(approval.id)) == "confirmed"
    later = add_threat(db)
    asyncio.run(pipeline.block_threat(later))
    pipeline._revert_provisional_containment({"revert_plan": {"unblock_ip": IP, "threat_id": later}})
    asyncio.run(pipeline._retry_pending_reverts())
    assert [b.blocked_by for b in db.get_blocked_ips()] == ["approval"]
    assert router.rules == ({IP} if with_router else set())


def test_a_block_that_is_gone_cannot_be_confirmed(
    db: Database, router: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    monkeypatch.setattr(pipeline, "_decide", decide("allow_and_notify", async_approval=True))
    asyncio.run(pipeline.block_threat(add_threat(db)))
    (approval,) = db.get_pending_approvals()
    assert asyncio.run(pipeline.unblock(IP))
    pipeline.approval_manager.approve(approval.id)
    assert asyncio.run(pipeline.carry_out(approval.id)) == "failed"


def test_an_approval_during_an_automatic_block_is_kept(
    db: Database, router: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    approved, automatic = db.get_threat(add_threat(db)), db.get_threat(add_threat(db))

    async def slow(ip: str, *a: str) -> bool:
        await asyncio.sleep(0.01)
        router.rules.add(ip)
        return True

    monkeypatch.setattr(response, "block_ip", slow)

    async def scenario() -> None:
        provisional = decide("allow_and_notify", async_approval=True)()
        await asyncio.gather(pipeline._apply_block(approved, None), pipeline._apply_block(automatic, provisional))

    asyncio.run(scenario())
    assert [b.blocked_by for b in db.get_blocked_ips()] == ["approval"]


@pytest.mark.parametrize("already_there", [True, False])
def test_a_new_router_takes_over_the_blocks(db: Database, router: SimpleNamespace, already_there: bool) -> None:
    db.insert_blocked_ip(BlockedIP(ip=IP, router_name="192.0.2.1", blocked_by="approval"))
    db.insert_blocked_ip(BlockedIP(ip="203.0.113.10", router_name=response.UNMANAGED))
    if already_there:
        router.rules.add(IP)
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.2")
    asyncio.run(pipeline._restore_lost_rules())
    assert router.rules == {IP}
    assert pipeline._approved_block(IP)
    assert {b.ip: b.router_name for b in db.get_blocked_ips()} == {
        IP: "192.0.2.2",
        "203.0.113.10": response.UNMANAGED,
    }


def test_a_freeze_stops_rules_from_being_restored(db, router, monkeypatch):
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    for ip in (IP, "203.0.113.9"):
        db.insert_blocked_ip(BlockedIP(ip=ip, router_name="192.0.2.1"))
    frozen = iter([False, True])
    monkeypatch.setattr(pipeline.policy_engine, "export_state", lambda: {"frozen": next(frozen)})
    asyncio.run(pipeline._restore_lost_rules())
    assert len(router.rules) == 1


def test_a_request_that_was_not_approved_is_not_carried_out(db, router, monkeypatch):
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    monkeypatch.setattr(pipeline, "_decide", decide("require_approval"))
    asyncio.run(pipeline.block_threat(add_threat(db)))
    (approval,) = db.get_pending_approvals()
    assert asyncio.run(pipeline.carry_out(approval.id)) == "failed"
    assert router.rules == set()


def test_investigate_needs_approval_and_then_stays(db):
    from daemon.detection import compute_escalation
    from daemon.models import AttackerProfile

    assert compute_escalation(500, EscalationLevel.CONTAIN) is EscalationLevel.PROFILED
    pipeline = ResponsePipeline(db=db)
    profile_id = db.upsert_profile(
        AttackerProfile(ip=IP, total_attempts=60, escalation_level=EscalationLevel.PROFILED)
    )
    approval_id = pipeline.approval_manager.create_checkpoint(profile_id, "escalate_to_investigate", "?")
    pipeline.approval_manager.approve(approval_id)
    assert asyncio.run(pipeline.carry_out(approval_id)) == "escalated"
    level = db.get_profile_by_ip(IP).escalation_level
    assert level is EscalationLevel.INVESTIGATE
    assert compute_escalation(500, level) is EscalationLevel.INVESTIGATE


def test_rules_lost_in_a_router_restart_come_back(db, router):
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    for ip in (IP, "203.0.113.9"):
        db.insert_blocked_ip(BlockedIP(ip=ip, router_name="192.0.2.1"))
    db.insert_blocked_ip(BlockedIP(ip="203.0.113.10", router_name="unmanaged"))

    router.up = False
    asyncio.run(pipeline._restore_lost_rules())
    assert router.rules == set()

    router.up = True
    for left in ({"203.0.113.9"}, {IP}, set()):  # whichever one is still there, the others come back
        router.rules = set(left)
        pipeline._next_rule_check = 0
        asyncio.run(pipeline._restore_lost_rules())
        assert router.rules == {IP, "203.0.113.9"}


def test_a_block_without_a_rollback_record_is_removed(db, router, monkeypatch):
    pipeline = ResponsePipeline(db=db, router_host="192.0.2.1")
    monkeypatch.setattr(pipeline, "_decide", decide("allow_and_notify", async_approval=True))

    def broken(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(pipeline.approval_manager, "create_checkpoint", broken)
    threat_id = add_threat(db)

    async def scenario():
        result = await pipeline.block_threat(threat_id)
        await asyncio.gather(*pipeline._background_tasks)
        return result

    assert asyncio.run(scenario()) == "failed"
    assert router.rules == set()
    assert db.get_blocked_ips() == []


@pytest.mark.parametrize(
    "answer, expected",
    [
        ((True, "INPUT0=0\nFORWARD0=0"), []),
        ((True, "INPUT0=0\nFORWARD0=1"), [IP]),
        ((True, "INPUT0=4\nFORWARD0=4"), None),
        ((True, ""), None),
        ((False, "timeout"), None),
    ],
)
def test_rule_check_reads_the_router_answer(monkeypatch, answer, expected):
    async def run(*a, **k):
        return answer

    monkeypatch.setattr(router_ssh, "_run_command", run)
    assert asyncio.run(router_ssh.missing_rules([IP], "r")) == expected


def test_database_is_private(eco_env):
    path = eco_env / "old.db"
    path.touch(mode=0o644)
    path.chmod(0o644)
    db = Database(path)
    db.insert_blocked_ip(BlockedIP(ip=IP))
    for file in eco_env.glob("old.db*"):
        assert stat.S_IMODE(file.stat().st_mode) == 0o600, file
    db.close()


@pytest.mark.parametrize("name", ["127.0.0.1", "192.168.1.5", "::1", "localhost", "mac.local", "x.ts.net", "ok.example"])
def test_known_hosts(name):
    assert _is_known_host(name, {"ok.example"})


def test_a_website_name_pointed_here_is_refused(db):
    async def scenario():
        async with TestClient(TestServer(create_api(db, ResponsePipeline(db=db)))) as client:
            return (await client.get("/api/threats", headers={"Host": "evil.example:8088"})).status

    assert asyncio.run(scenario()) == 421


def uninstall(home, *args, **env):
    script = Path(__file__).resolve().parent.parent / "scripts" / "uninstall.sh"
    fake = home / "bin"
    fake.mkdir(exist_ok=True)
    (fake / "pkill").write_text("#!/bin/sh\nexit 1\n")
    (fake / "pkill").chmod(0o755)
    return subprocess.run(
        ["bash", str(script), *args],
        env={"HOME": str(home), "PATH": f"{fake}:{os.environ['PATH']}", **env},
        input="",
        capture_output=True,
        text=True,
    )


def test_uninstall_asks_even_in_ci(tmp_path):
    data = tmp_path / ".aegissiem-daemon"
    data.mkdir()
    assert uninstall(tmp_path, CI="true").returncode != 0
    assert data.exists()
    assert uninstall(tmp_path, "--yes").returncode == 0
    assert not data.exists()


def test_uninstall_refuses_the_home_folder(tmp_path):
    (tmp_path / "keep").touch()
    for path in (str(tmp_path), str(tmp_path.parent), f"{tmp_path}/x/..", "/", "relative"):
        result = uninstall(tmp_path, "--yes", CYBER_HARNESS_STATE_DIR=path)
        assert result.returncode != 0, path
        assert (tmp_path / "keep").exists()


def test_uninstall_does_not_run_text_in_a_path(tmp_path):
    odd = tmp_path / "a $(touch hacked) b"
    odd.mkdir()
    assert uninstall(tmp_path, "--yes", CYBER_HARNESS_STATE_DIR=str(odd)).returncode == 0
    assert not odd.exists()
    assert not Path("hacked").exists()


def test_a_sign_in_code_never_reaches_the_ai_provider(db, monkeypatch):
    prompts = []

    async def answer(prompt, *a, **k):
        prompts.append(prompt)
        return "ok", "m", "p"

    monkeypatch.setattr("daemon.llm_backend.analyze", answer)
    body = {"project": "x", "detail": "keep me", "step_up_token": "secret-token", "totp_code": "123456"}

    async def scenario():
        async with TestClient(TestServer(create_api(db, ResponsePipeline(db=db)))) as client:
            return (await client.post("/api/analyze", json=body)).status

    assert asyncio.run(scenario()) == 200
    assert "keep me" in prompts[0]
    assert "secret-token" not in prompts[0] and "123456" not in prompts[0]


def test_severity_is_filtered_before_the_limit(db):
    for severity in (Severity.CRITICAL, Severity.LOW, Severity.LOW):
        db.insert_threat(ThreatEvent(timestamp=datetime.utcnow(), severity=severity))

    async def scenario():
        async with TestClient(TestServer(create_api(db, ResponsePipeline(db=db)))) as client:
            return await (await client.get("/api/threats?status=open&severity=high,critical&limit=1")).json()

    assert [t["severity"] for t in asyncio.run(scenario())] == ["CRITICAL"]


def test_mcp_tools_tell_recorded_addresses_from_blocked_ones(db, monkeypatch):
    path = Path(__file__).resolve().parent.parent / "mcp-servers"
    monkeypatch.syspath_prepend(str(path))
    spec = importlib.util.spec_from_file_location("aegissiem_server", path / "aegissiem-server.py")
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)
    db.insert_blocked_ip(BlockedIP(ip=IP, router_name="192.0.2.1"))
    db.insert_blocked_ip(BlockedIP(ip="203.0.113.10", router_name=response.UNMANAGED))
    monkeypatch.setattr(server, "DB_PATH", Path(db.conn.execute("PRAGMA database_list").fetchone()["file"]))
    status = server.handle_tool_call("get_status", {})
    assert (status["blocked_ips"], status["recorded_only"]) == (1, 1)
    enforced = {row["ip"]: row["enforced"] for row in server.handle_tool_call("get_blocked_ips", {})}
    assert enforced == {IP: True, "203.0.113.10": False}
