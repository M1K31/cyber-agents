"""CLI installer for the Cyber Claude Harness.

Installs Claude Code agents, skills, commands, hooks, MCP servers,
and the AegisSIEM daemon into a target project directory.

Usage:
    cyber-harness install /path/to/AI-for-Survival --profile ai-survival
    cyber-harness install /path/to/LogAnalysis --profile loganalysis
    cyber-harness install /path/to/project --profile full
    cyber-harness status /path/to/project
    cyber-harness uninstall /path/to/project
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any


def _find_harness_root() -> Path:
    """Locate the harness root directory containing agents/, skills/, etc."""
    # 1. Editable install or direct run: parent.parent has agents/
    candidate = Path(__file__).parent.parent
    if (candidate / "agents").is_dir():
        return candidate
    # 2. Installed via pip: check for a .harness-root marker
    marker = candidate / ".harness-root"
    if marker.exists():
        return Path(marker.read_text().strip())
    # 3. Environment variable override
    env_root = os.environ.get("CYBER_HARNESS_ROOT")
    if env_root:
        return Path(env_root)
    # 4. Installed package
    return candidate / "cyber_agents_assets"


HARNESS_ROOT = _find_harness_root()

MANIFEST = ".cyber-harness.json"
SETTINGS = ".claude/settings.json"
MCP_FILE = ".mcp.json"
BACKUP_SUFFIX = ".before-cyber-harness"

# Components available for installation
COMPONENTS = {
    "agents": {
        "source": "agents",
        "target": ".claude/agents",
        "files": [
            "log-analyst.md",
            "network-guardian.md",
            "knowledge-agent.md",
            "threat-hunter.md",
            "incident-responder.md",
            "red-team-lead.md",
            "exploit-researcher.md",
        ],
    },
    "skills": {
        "source": "skills",
        "target": ".claude/skills",
        "files": [
            "ollama-inference/SKILL.md",
            "syslog-analysis/SKILL.md",
            "router-management/SKILL.md",
            "kali-linux-tooling/SKILL.md",
            "macos-tooling/SKILL.md",
            "defense-evasion/SKILL.md",
            "yara-rule-creation/SKILL.md",
        ],
    },
    "commands": {
        "source": "commands",
        "target": ".claude/commands",
        "files": [
            "analyze.md",
            "block.md",
            "status.md",
            "triage.md",
            "scan.md",
            "hunt.md",
        ],
    },
    "rules": {
        "source": "rules",
        "files": [
            "opsec.md",
            "safe-harbor.md",
            "data-handling.md",
            "reporting-standards.md",
        ],
    },
    "contexts": {
        "source": "contexts",
        "files": ["research.md", "active-engagement.md"],
    },
    "hooks": {
        "source": "scripts/hooks",
        "files": [
            "pre-command-scope-check.js",
            "ioc-extractor.js",
            "post-session-sanitize.js",
            "threat-data-watcher.js",
            "ecosystem-event-publisher.js",
            "lib/command-parser.js",
            "lib/ip-ranges.js",
            "lib/project-dir.js",
        ],
    },
    "mcp-configs": {
        "source": "mcp-configs",
        "files": [
            "aegissiem-mcp.json",
            "ecosystem-mcp.json",
            "shodan-mcp.json",
            "virustotal-mcp.json",
            "splunk-mcp.json",
        ],
    },
    "mcp-servers": {
        "source": "mcp-servers",
        "files": [
            "aegissiem-server.py",
            "ecosystem-server.py",
        ],
    },
    "dashboard": {
        "source": "dashboard",
        "files": ["index.html", "style.css", "app.js", "confirm.js", "theme.js"],
    },
    "scripts": {
        "source": "scripts",
        "files": ["ensure-ollama.sh", "ollama-env.sh"],
    },
}

# Installation profiles — which components each project needs
PROFILES = {
    "ai-survival": {
        "description": "AI-for-Survival: Claude Code agents for LLM management + knowledge base",
        "components": [
            "agents",
            "skills",
            "commands",
            "rules",
            "contexts",
            "hooks",
            "mcp-configs",
            "mcp-servers",
            "scripts",
        ],
        "claude_md_template": "ai-survival",
    },
    "loganalysis": {
        "description": "LogAnalysis/AegisSIEM: Daemon + Claude Code agents for threat detection",
        "components": [
            "agents",
            "skills",
            "commands",
            "rules",
            "contexts",
            "hooks",
            "mcp-configs",
            "mcp-servers",
            "dashboard",
            "scripts",
        ],
        "claude_md_template": "loganalysis",
    },
    "full": {
        "description": "Full harness: all components for standalone deployment",
        "components": list(COMPONENTS.keys()),
        "claude_md_template": "full",
    },
}


def log(msg: str, level: str = "info"):
    prefix = {"info": "  ", "ok": "  [OK]", "skip": "  [--]", "err": "  [!!]"}
    print(f"{prefix.get(level, '  ')} {msg}")


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _component_files(name: str) -> list[tuple[Path, str]]:
    """Each file of a component: where it comes from, and its path inside the project."""
    comp = COMPONENTS[name]
    folder = comp.get("target", comp["source"])
    return [(HARNESS_ROOT / comp["source"] / f, f"{folder}/{f}") for f in comp["files"]]


def _load_manifest(target: Path) -> dict[str, Any]:
    """What the installer put into the project: files with checksums, hooks and MCP servers."""
    manifest: dict[str, Any] = {"files": {}, "hooks": [], "mcp": {}, "claude_md_section": ""}
    path = target / MANIFEST
    if path.exists():
        manifest.update(json.loads(path.read_text()))
    return manifest


def _save_manifest(target: Path, manifest: dict[str, Any]) -> None:
    (target / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n")


def _legacy_files(target: Path) -> dict[str, str]:
    """Unchanged files from an install made before the manifest existed."""
    known = json.loads((Path(__file__).parent / "legacy_files.json").read_text())
    return {rel: sha for rel, sha in known.items() if (target / rel).is_file() and _digest(target / rel) == sha}


def _remove(target: Path, rel: str) -> None:
    """Delete one file, and the folders that are empty after it."""
    path = target / rel
    path.unlink()
    for parent in path.parents:
        if parent == target or any(parent.iterdir()):
            break
        parent.rmdir()


def _read_json(path: Path) -> dict[str, Any]:
    """An existing JSON settings file. Stops rather than replace one that can't be read."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Error: {path} is not valid JSON ({exc}). Fix it and run the command again.") from exc
    if not isinstance(data, dict):
        raise SystemExit(f"Error: {path} does not hold a JSON object. Fix it and run the command again.")
    return data


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def _install_file(content: bytes, src: Path, target: Path, rel: str, manifest: dict[str, Any], force: bool) -> bool:
    """Write one file. A file the user made or changed is kept, or backed up with --force."""
    dst = target / rel
    ours = manifest["files"]
    if dst.exists() and rel not in ours and dst.read_bytes() == content:
        log(f"{rel}: already there, stays yours", "ok")
        return True
    if dst.exists() and dst.read_bytes() != content and _digest(dst) != ours.get(rel):
        if not force:
            log(f"{rel}: has your changes, kept (use --force to replace it)", "skip")
            return False
        backup = dst.with_name(dst.name + BACKUP_SUFFIX)
        number = 1
        while backup.exists() and backup.read_bytes() != dst.read_bytes():
            number += 1
            backup = dst.with_name(f"{dst.name}{BACKUP_SUFFIX}-{number}")
        if not backup.exists():
            shutil.copy2(dst, backup)
            log(f"{rel}: your version saved as {backup.name}", "ok")
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(content)
    shutil.copymode(src, dst)
    ours[rel] = _digest(dst)
    log(rel, "ok")
    return True


def install_component(name: str, target: Path, manifest: dict[str, Any], force: bool = False) -> tuple[int, int]:
    """Install a component's files. Returns (installed_count, skipped_count)."""
    results = [
        _install_file(src.read_bytes(), src, target, rel, manifest, force) for src, rel in _component_files(name)
    ]
    return sum(results), len(results) - sum(results)


def _hook_commands(entries: list[dict[str, Any]]) -> list[str]:
    return [h.get("command", "") for entry in entries for h in entry.get("hooks", [])]


def _registrations(hooks: dict[str, Any]) -> list[list[Any]]:
    """Every registered hook as [event, matcher, hook]."""
    return [
        [event, entry.get("matcher", ""), hook]
        for event, entries in hooks.items()
        for entry in entries
        for hook in entry.get("hooks", [])
    ]


def _without_hooks(settings: dict[str, Any], manifest: dict[str, Any]) -> dict[str, Any]:
    """The same settings without the hooks that the installer added and nobody changed since."""
    hooks: dict[str, Any] = {}
    for event, entries in settings.get("hooks", {}).items():
        kept = []
        for entry in entries:
            matcher = entry.get("matcher", "")
            left = [h for h in entry.get("hooks", []) if [event, matcher, h] not in manifest["hooks"]]
            if left or not entry.get("hooks"):
                kept.append({**entry, "hooks": left})
        if kept:
            hooks[event] = kept
    result = {k: v for k, v in settings.items() if k != "hooks"}
    return {**result, "hooks": hooks} if hooks else result


def _scripts_in_use(settings: dict[str, Any], files: dict[str, str]) -> set[str]:
    """Installed files that the hooks in these settings need: their scripts, and what those load."""
    commands = [hook.get("command", "") for _, _, hook in _registrations(settings.get("hooks", {}))]
    scripts = {rel for _, rel in _component_files("hooks") if any(rel in command for command in commands)}
    if not scripts:
        return set()
    shared = {rel for rel in files if rel.startswith("scripts/hooks/lib/")}
    return (scripts | shared | {"scripts/authorized_scope.json"}) & set(files)


def install_hooks(target: Path, manifest: dict[str, Any]) -> None:
    """Register the hooks in .claude/settings.json, next to any the project already has."""
    text = (HARNESS_ROOT / "hooks" / "hooks.json").read_text()
    ours = json.loads(text.replace("${CLAUDE_PLUGIN_ROOT}", "$CLAUDE_PROJECT_DIR"))["hooks"]
    path = target / SETTINGS
    settings = _without_hooks(_read_json(path), manifest)
    # Registrations that are there already stay the user's, also when they run the same script.
    existing = [[event, matcher, h.get("command")] for event, matcher, h in _registrations(settings.get("hooks", {}))]
    added: dict[str, Any] = {}
    for event, entries in ours.items():
        for entry in entries:
            new = [h for h in entry["hooks"] if [event, entry.get("matcher", ""), h["command"]] not in existing]
            if new:
                added.setdefault(event, []).append({**entry, "hooks": new})
    for event, entries in added.items():
        settings.setdefault("hooks", {}).setdefault(event, []).extend(entries)
    _write_json(path, settings)
    manifest["hooks"] = _registrations(added)
    log(f"{SETTINGS}: {len(_registrations(ours))} hooks registered", "ok")


def install_mcp(target: Path, manifest: dict[str, Any]) -> None:
    """Register the two bundled MCP servers in .mcp.json."""
    path = target / MCP_FILE
    config = _read_json(path)
    servers = config.setdefault("mcpServers", {})
    for name in ("aegissiem", "ecosystem"):
        entry = {
            # The Python that has the harness installed, unless the variable names another.
            "command": f"${{CYBER_HARNESS_PYTHON:-{sys.executable}}}",
            "args": [f"${{CLAUDE_PROJECT_DIR:-.}}/mcp-servers/{name}-server.py"],
        }
        if name in servers and servers[name] != manifest["mcp"].get(name):
            how = "already set up" if servers[name] == entry else "already set up differently, kept"
            log(f"{MCP_FILE}: {name} is {how}", "skip")
            continue
        servers[name] = manifest["mcp"][name] = entry
        log(f"{MCP_FILE}: {name}", "ok")
    _write_json(path, config)


CLAUDE_MD_SECTION = """
## Cyber Claude Harness

This project includes the Cyber Claude Harness for cybersecurity operations.

All agents must follow the rules in `rules/` (opsec, safe-harbor, data-handling, reporting-standards).

### Installed Components
- Agents: `.claude/agents/` (log-analyst, network-guardian, knowledge-agent, etc.)
- Skills: `.claude/skills/` (ollama-inference, syslog-analysis, router-management, etc.)
- Commands: `/analyze`, `/block`, `/status`, `/triage`, `/scan`, `/hunt`
- Hooks: `scripts/hooks/`, registered in `.claude/settings.json`
- MCP Servers: `mcp-servers/`, registered in `.mcp.json`
- Engagement scope: `scripts/authorized_scope.json`

### Ollama Integration
1. Ensure Ollama is running: `scripts/ensure-ollama.sh`
2. Source environment: `source scripts/ollama-env.sh`
3. Start Claude Code: `claude`

### AegisSIEM Daemon
Start: `aegissiem-daemon` (or `python -m daemon.aegissiem_daemon`)
Config: `~/.aegissiem-daemon/config.yml`
Dashboard: `http://localhost:8088`
"""


def install_claude_md(target: Path, manifest: dict[str, Any], force: bool = False) -> None:
    """Create CLAUDE.md, or add a section to the one the project has. Never replaces the user's text."""
    src = HARNESS_ROOT / "CLAUDE.md"
    dst = target / "CLAUDE.md"
    content = src.read_text()
    for name in ("agents", "skills", "commands"):
        content = content.replace(f"`{name}/", f"`.claude/{name}/")
    content = content.replace("`hooks/hooks.json`", f"`{SETTINGS}`")

    if not dst.exists() or force or _digest(dst) == manifest["files"].get("CLAUDE.md"):
        _install_file(content.encode(), src, target, "CLAUDE.md", manifest, force)
        return

    existing = dst.read_text()
    previous = manifest["claude_md_section"]
    if previous and previous in existing:
        existing = existing.replace(previous, "")
    elif "## Cyber Claude Harness" in existing or existing == content:
        log("CLAUDE.md: harness section already present", "skip")
        return
    dst.write_text(existing + CLAUDE_MD_SECTION)
    manifest["claude_md_section"] = CLAUDE_MD_SECTION
    log("CLAUDE.md: harness section added", "ok")


def install_vault(target: Path) -> None:
    """Create vault directories for data storage."""
    (target / "vault" / "threat-data").mkdir(parents=True, exist_ok=True)
    log("vault/threat-data/: created", "ok")


def install_authorized_scope(target: Path, manifest: dict[str, Any]) -> None:
    """Install authorized_scope.json if not present. An existing one is never touched."""
    src = HARNESS_ROOT / "scripts" / "authorized_scope.json"
    rel = "scripts/authorized_scope.json"
    if (target / rel).exists():
        log(f"{rel}: yours, kept", "skip")
    else:
        _install_file(src.read_bytes(), src, target, rel, manifest, False)


def _target(args: argparse.Namespace) -> Path:
    target = Path(args.target).resolve()
    if not target.is_dir():
        raise SystemExit(f"Error: target directory does not exist: {target}")
    return target


def _not_the_harness_itself(target: Path) -> None:
    if target == HARNESS_ROOT.resolve():
        raise SystemExit("Error: this is the harness's own folder. Name the project to work on.")


def cmd_install(args: argparse.Namespace) -> None:
    """Install harness components into a target project."""
    target = _target(args)
    _not_the_harness_itself(target)
    profile = PROFILES[args.profile]
    print(f"\nInstalling Cyber Claude Harness ({args.profile})")
    print(f"  Profile: {profile['description']}")
    print(f"  Target:  {target}")
    print(f"  Force:   {args.force}\n")

    # Checked before anything is written.
    _read_json(target / SETTINGS)
    _read_json(target / MCP_FILE)

    manifest = _load_manifest(target)
    legacy = {} if (target / MANIFEST).exists() else _legacy_files(target)
    manifest["files"].update(legacy)
    installed = skipped = 0
    try:
        for name in profile["components"]:
            print(f"[{name}]")
            done, kept = install_component(name, target, manifest, args.force)
            installed += done
            skipped += kept

        print("\n[project settings]")
        install_hooks(target, manifest)
        install_mcp(target, manifest)
        install_claude_md(target, manifest, args.force)
        install_vault(target)
        install_authorized_scope(target, manifest)

        # Earlier versions used folders that Claude Code does not read.
        for rel in legacy:
            if rel.split("/")[0] in ("agents", "skills", "commands", "hooks"):
                _remove(target, rel)
                del manifest["files"][rel]
                log(f"{rel}: old copy removed", "ok")
    finally:
        _save_manifest(target, manifest)

    print(f"\nDone. Installed {installed} files, skipped {skipped}.")
    print("\nNext steps:")
    print(f"  1. cd {target}")
    print("  2. Put your engagement's targets in scripts/authorized_scope.json")
    print("  3. ./scripts/ensure-ollama.sh        # Ensure Ollama + qwen2.5-coder")
    print("  4. source scripts/ollama-env.sh       # Configure Claude Code env")
    print("  5. aegissiem-daemon &                 # Start daemon (optional)")
    print("  6. claude                             # Launch Claude Code")


def cmd_status(args: argparse.Namespace) -> None:
    """Show installation status for a target project."""
    target = _target(args)
    manifest = _load_manifest(target)
    print("\nCyber Claude Harness — Installation Status")
    print(f"Target: {target}\n")

    for name in COMPONENTS:
        files = [rel for _, rel in _component_files(name)]
        present = sum((target / rel).exists() for rel in files)
        icon = "+" if present == len(files) else ("~" if present else "-")
        print(f"  [{icon}] {name:15s} {'complete' if present == len(files) else f'{present}/{len(files)}'}")

    registered = [
        c for entries in _read_json(target / SETTINGS).get("hooks", {}).values() for c in _hook_commands(entries)
    ]
    hooks = sum(hook["command"] in registered for _, _, hook in manifest["hooks"])
    servers = [n for n in manifest["mcp"] if n in _read_json(target / MCP_FILE).get("mcpServers", {})]
    claude_md = target / "CLAUDE.md"
    section = claude_md.exists() and any(
        t in claude_md.read_text() for t in ("Cyber Claude Harness", "Cyber Claude Agents")
    )
    print(f"  [{'+' if hooks else '-'}] {'hooks':15s} {hooks} registered in {SETTINGS}")
    print(f"  [{'+' if servers else '-'}] {'MCP servers':15s} {', '.join(servers) or 'none'} in {MCP_FILE}")
    print(f"  [{'+' if section else '-'}] CLAUDE.md")
    print(f"  [{'+' if (target / 'vault' / 'threat-data').exists() else '-'}] vault/threat-data")


def cmd_uninstall(args: argparse.Namespace) -> None:
    """Remove what the installer added. Files the user made or changed stay."""
    target = _target(args)
    _not_the_harness_itself(target)
    print(f"\nUninstalling Cyber Claude Harness from {target}\n")

    manifest = _load_manifest(target)
    if not (target / MANIFEST).exists():
        manifest["files"] = _legacy_files(target)
        print("No install record found (older version): removing only files that are unchanged.")
    settings = _read_json(target / SETTINGS)
    config = _read_json(target / MCP_FILE)

    # Hooks that the user set up stay, so the scripts they run stay too.
    in_use = _scripts_in_use(_without_hooks(settings, manifest), manifest["files"])
    removed = 0
    for rel, sha in manifest["files"].items():
        path = target / rel
        if not path.is_file() or rel in in_use:
            continue
        if _digest(path) != sha:
            log(f"{rel}: has your changes, kept", "skip")
            continue
        _remove(target, rel)
        removed += 1

    if manifest["hooks"] and settings:
        _write_or_remove(target, SETTINGS, _without_hooks(settings, manifest))
        log(f"{SETTINGS}: hooks removed", "ok")
    if manifest["mcp"] and config:
        servers = {n: e for n, e in config.get("mcpServers", {}).items() if manifest["mcp"].get(n) != e}
        rest = {k: v for k, v in config.items() if k != "mcpServers"}
        _write_or_remove(target, MCP_FILE, {**rest, "mcpServers": servers} if servers else rest)
        log(f"{MCP_FILE}: servers removed", "ok")
    claude_md = target / "CLAUDE.md"
    if manifest["claude_md_section"] and claude_md.exists():
        text = claude_md.read_text()
        if manifest["claude_md_section"] in text:
            claude_md.write_text(text.replace(manifest["claude_md_section"], ""))
            log("CLAUDE.md: harness section removed", "ok")
        else:
            log("CLAUDE.md: the harness section has your changes, kept", "skip")
    (target / MANIFEST).unlink(missing_ok=True)
    if in_use:
        # Remembered, so that a later uninstall can remove them.
        left = {rel: sha for rel, sha in manifest["files"].items() if rel in in_use}
        _save_manifest(target, {"files": left, "hooks": [], "mcp": {}, "claude_md_section": ""})
        log(f"Hooks that you set up in {SETTINGS} still run these files, so they stay:", "err")
        for rel in sorted(in_use):
            log(f"  {rel}")
        log("To remove them, delete those hooks and run uninstall again.")

    print(f"\nRemoved {removed} files. The vault/ folder and its data were kept.")
    for backup in sorted(target.rglob(f"*{BACKUP_SUFFIX}*")):
        print(f"Your earlier version is still here: {backup.relative_to(target)}")


def _write_or_remove(target: Path, rel: str, data: dict[str, Any]) -> None:
    if data:
        _write_json(target / rel, data)
    else:
        _remove(target, rel)


def main():
    parser = argparse.ArgumentParser(
        prog="cyber-harness",
        description="Cyber Claude Harness — Install cybersecurity Claude Code agents into projects",
    )
    sub = parser.add_subparsers(dest="command")

    p_install = sub.add_parser("install", help="Install harness into a project")
    p_install.add_argument("target", help="Target project directory")
    p_install.add_argument(
        "--profile",
        "-p",
        choices=list(PROFILES.keys()),
        default="full",
        help="Installation profile (default: full)",
    )
    p_install.add_argument(
        "--force",
        "-f",
        action="store_true",
        help="Overwrite existing files",
    )

    p_status = sub.add_parser("status", help="Show installation status")
    p_status.add_argument("target", help="Target project directory")

    p_uninstall = sub.add_parser("uninstall", help="Remove harness from a project")
    p_uninstall.add_argument("target", help="Target project directory")

    args = parser.parse_args()

    commands = {
        "install": cmd_install,
        "status": cmd_status,
        "uninstall": cmd_uninstall,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
