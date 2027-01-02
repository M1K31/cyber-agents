"""The installer puts files where Claude Code reads them, and uninstall leaves the user's own alone."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from installer import cli

REPO = Path(__file__).resolve().parent.parent


def run(monkeypatch: pytest.MonkeyPatch, *args: str | Path) -> None:
    monkeypatch.setattr(sys, "argv", ["cyber-harness", *map(str, args)])
    cli.main()


def tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_every_shipped_file_is_listed() -> None:
    for name, comp in cli.COMPONENTS.items():
        for src, _ in cli._component_files(name):
            assert src.is_file(), f"{src} is listed but missing"
    for folder in ("agents", "skills", "commands", "rules", "contexts", "scripts/hooks", "mcp-servers", "dashboard"):
        name = "hooks" if folder == "scripts/hooks" else folder
        shipped = {
            str(p.relative_to(REPO / folder))
            for p in (REPO / folder).rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and not p.name.startswith(".")
        }
        assert shipped == set(cli.COMPONENTS[name]["files"])


def test_install_uses_the_places_claude_code_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run(monkeypatch, "install", tmp_path)
    assert (tmp_path / ".claude/agents/log-analyst.md").exists()
    assert (tmp_path / ".claude/commands/scan.md").exists()
    assert (tmp_path / ".claude/skills/syslog-analysis/SKILL.md").exists()
    settings = json.loads((tmp_path / ".claude/settings.json").read_text())
    assert settings["hooks"]["PreToolUse"][0]["matcher"] == "Bash"
    for entries in settings["hooks"].values():
        for command in cli._hook_commands(entries):
            script = command.split('"')[1].replace("$CLAUDE_PROJECT_DIR", str(tmp_path))
            assert Path(script).is_file(), command
    assert set(json.loads((tmp_path / ".mcp.json").read_text())["mcpServers"]) == {"aegissiem", "ecosystem"}


def ask_scope_hook(tmp_path: Path, command_line: str) -> str:
    """What the installed scope check prints for a command, while the engagement is running."""
    scope_file = tmp_path / "scripts/authorized_scope.json"
    scope = json.loads(scope_file.read_text())
    scope["engagement"].update(start_date="2000-01-01T00:00:00Z", end_date="2999-12-31T23:59:59Z")
    scope["testing_hours"] = None
    scope_file.write_text(json.dumps(scope))
    settings = json.loads((tmp_path / ".claude/settings.json").read_text())
    command = settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    call = {"tool_name": "Bash", "tool_input": {"command": command_line}}
    return subprocess.run(
        command,
        shell=True,
        input=json.dumps(call),
        capture_output=True,
        text=True,
        check=True,
        env={"PATH": os.environ["PATH"], "CLAUDE_PROJECT_DIR": str(tmp_path)},
    ).stdout


def test_installed_scope_hook_checks_the_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run(monkeypatch, "install", tmp_path)
    output = json.loads(ask_scope_hook(tmp_path, "nmap 203.0.113.9"))["hookSpecificOutput"]
    assert output["permissionDecision"] == "deny"
    assert "203.0.113.9 is not inside an authorized IP range" in output["permissionDecisionReason"]
    assert ask_scope_hook(tmp_path, "nmap 10.0.0.5") == ""


def test_install_then_uninstall_gives_back_the_same_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".claude/agents").mkdir(parents=True)
    (tmp_path / ".claude/agents/mine.md").write_text("mine")
    (tmp_path / ".claude/agents/threat-hunter.md").write_text("my own hunter")
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules/opsec.md").write_text("my rules")
    (tmp_path / "CLAUDE.md").write_text("# My project\n")
    hook = {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo mine"}]}
    (tmp_path / ".claude/settings.json").write_text(
        json.dumps({"model": "opus", "hooks": {"PreToolUse": [hook]}}, indent=2) + "\n"
    )
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"mine": {"command": "x"}}}, indent=2) + "\n")
    before = tree(tmp_path)

    run(monkeypatch, "install", tmp_path)
    run(monkeypatch, "install", tmp_path)  # a second run adds nothing twice
    settings = json.loads((tmp_path / ".claude/settings.json").read_text())
    commands = [c for e in settings["hooks"].values() for c in cli._hook_commands(e)]
    assert "echo mine" in commands and len(commands) == len(set(commands)) == 6

    run(monkeypatch, "uninstall", tmp_path)
    assert tree(tmp_path) == before


def test_uninstall_keeps_changed_files_and_collected_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run(monkeypatch, "install", tmp_path)
    (tmp_path / "scripts/authorized_scope.json").write_text('{"mine": true}')
    (tmp_path / "vault/iocs.csv").write_text("data")
    run(monkeypatch, "uninstall", tmp_path)
    assert set(tree(tmp_path)) == {"scripts/authorized_scope.json", "vault/iocs.csv"}


def test_force_saves_the_users_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "CLAUDE.md").write_text("# My project\n")
    run(monkeypatch, "install", tmp_path, "--force")
    run(monkeypatch, "install", tmp_path, "--force")
    run(monkeypatch, "uninstall", tmp_path)
    assert tree(tmp_path) == {"CLAUDE.md.before-cyber-harness": b"# My project\n"}


def test_every_version_replaced_by_force_is_saved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rule = tmp_path / "rules/opsec.md"
    rule.parent.mkdir()
    for text in ("first", "second"):
        rule.write_text(text)
        run(monkeypatch, "install", tmp_path, "--force")
    saved = {p.name: p.read_text() for p in rule.parent.glob("opsec.md.*")}
    assert saved == {"opsec.md.before-cyber-harness": "first", "opsec.md.before-cyber-harness-2": "second"}


def test_an_identical_file_from_before_stays_the_users(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules/opsec.md").write_bytes((REPO / "rules/opsec.md").read_bytes())
    monkeypatch.setattr(cli, "_legacy_files", lambda target: {})
    before = tree(tmp_path)
    run(monkeypatch, "install", tmp_path)
    run(monkeypatch, "uninstall", tmp_path)
    assert tree(tmp_path) == before


def test_registrations_from_before_stay_the_users(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run(monkeypatch, "install", tmp_path)
    settings = json.loads((tmp_path / ".claude/settings.json").read_text())
    config = (tmp_path / ".mcp.json").read_text()
    run(monkeypatch, "uninstall", tmp_path)

    # The user registered one hook as it is, and the same script once more for another tool.
    mine = settings["hooks"]["PreToolUse"][0]
    mine["hooks"][0]["timeout"] = 99
    other = {
        "matcher": "Write",
        "hooks": [{"type": "command", "command": settings["hooks"]["Stop"][0]["hooks"][0]["command"]}],
    }
    (tmp_path / ".claude").mkdir(exist_ok=True)
    (tmp_path / ".claude/settings.json").write_text(
        json.dumps({"hooks": {"PreToolUse": [mine, other]}}, indent=2) + "\n"
    )
    (tmp_path / ".mcp.json").write_text(config)
    before = tree(tmp_path)

    run(monkeypatch, "install", tmp_path)
    run(monkeypatch, "install", tmp_path)
    after = json.loads((tmp_path / ".claude/settings.json").read_text())
    assert len(cli._registrations(after["hooks"])) == len(cli._registrations(settings["hooks"])) + 1
    run(monkeypatch, "uninstall", tmp_path)
    left = tree(tmp_path)
    assert {rel: left[rel] for rel in before} == before
    assert all(rel.startswith("scripts/") or rel == cli.MANIFEST for rel in set(left) - set(before))


def test_hooks_that_the_user_adds_or_changes_later_stay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run(monkeypatch, "install", tmp_path)
    path = tmp_path / ".claude/settings.json"
    settings = json.loads(path.read_text())
    settings["hooks"]["Stop"][0]["hooks"][0]["timeout"] = 99
    script = settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    mine = {"matcher": "Write", "hooks": [{"type": "command", "command": script}]}
    settings["hooks"]["PreToolUse"].append(mine)
    path.write_text(json.dumps(settings))
    count = len(cli._registrations(settings["hooks"]))

    run(monkeypatch, "install", tmp_path)
    assert len(cli._registrations(json.loads(path.read_text())["hooks"])) == count
    run(monkeypatch, "uninstall", tmp_path)
    assert json.loads(path.read_text()) == {"hooks": {"PreToolUse": [mine], "Stop": settings["hooks"]["Stop"]}}

    # The scripts of those hooks stay and work; the rest is gone.
    assert "deny" in ask_scope_hook(tmp_path, "nmap 203.0.113.9")
    assert {p.name for p in (tmp_path / "scripts/hooks").glob("*.js")} == {
        "pre-command-scope-check.js",
        "post-session-sanitize.js",
    }
    assert not (tmp_path / ".claude/agents").exists()

    # Without the hooks, a second uninstall removes them. The scope file was edited, so it stays.
    path.write_text("{}")
    run(monkeypatch, "uninstall", tmp_path)
    assert set(tree(tmp_path)) == {".claude/settings.json", "scripts/authorized_scope.json"}


def test_unreadable_settings_stop_the_install_before_it_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude/settings.json").write_text("{ broken")
    with pytest.raises(SystemExit):
        run(monkeypatch, "install", tmp_path)
    assert set(tree(tmp_path)) == {".claude/settings.json"}


def test_older_install_is_moved_or_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    content = b"old shipped file"
    monkeypatch.setattr(
        cli, "_legacy_files", lambda t: {"agents/log-analyst.md": cli._digest(t / "agents/log-analyst.md")}
    )
    (tmp_path / "agents").mkdir()
    (tmp_path / "agents/log-analyst.md").write_bytes(content)
    (tmp_path / "agents/mine.md").write_text("mine")
    run(monkeypatch, "install", tmp_path)
    assert not (tmp_path / "agents/log-analyst.md").exists()
    assert (tmp_path / "agents/mine.md").exists()


def test_harness_folder_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit):
        run(monkeypatch, "uninstall", cli.HARNESS_ROOT)
