"""Shared UI assets: hermetic serving, clean absence, and erasure docs (CodeRabbit CA-T27, CA-T28, CA-T47)."""
from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

from daemon import ecosystem_bridge
from daemon.aegissiem_daemon import create_api
from daemon.db import Database
from daemon.response import ResponsePipeline

REPO = Path(__file__).resolve().parent.parent


def _get(eco_env, paths):
    db = Database(str(eco_env / "aegissiem.db"))
    app = create_api(db, ResponsePipeline(db=db))

    async def go():
        out = {}
        async with TestClient(TestServer(app)) as client:
            for path in paths:
                resp = await client.get(path)
                out[path] = (resp.status, await resp.text())
        return out

    try:
        return asyncio.run(go())
    finally:
        db.close()


def test_ui_assets_are_served_from_the_ecosystem_root(eco_env, monkeypatch):
    # Provision stub assets instead of depending on a sibling appEcosystem
    # checkout having run `npm run build` (dist/ is not committed there).
    root = eco_env / "eco"
    (root / "theme").mkdir(parents=True)
    (root / "theme" / "ecosystem-theme.css").write_text(":root{--stub:1}")
    dist = root / "packages" / "ecosystem-ui-controls" / "dist"
    dist.mkdir(parents=True)
    (dist / "ecosystem-ui-controls.js").write_text("globalThis.EcosystemUIControls={};")
    monkeypatch.setattr(ecosystem_bridge, "_find_ecosystem_root", lambda: root)

    got = _get(eco_env, ["/ui/ecosystem-theme.css", "/ui/ecosystem-ui-controls.js"])

    assert got["/ui/ecosystem-theme.css"] == (200, ":root{--stub:1}")
    assert got["/ui/ecosystem-ui-controls.js"] == (200, "globalThis.EcosystemUIControls={};")


def test_dashboard_still_loads_and_explains_itself_when_assets_are_absent(eco_env, monkeypatch):
    monkeypatch.setattr(ecosystem_bridge, "resolve_ui_asset_path", lambda filename: None)

    got = _get(eco_env, ["/ui/ecosystem-ui-controls.js", "/ui/ecosystem-theme.css", "/dashboard/"])

    assert got["/ui/ecosystem-ui-controls.js"][0] == 404
    assert got["/ui/ecosystem-theme.css"][0] == 404
    status, html = got["/dashboard/"]
    assert status == 200
    # The page carries a notice the script reveals when the controls did not load,
    # rather than silently rendering without a policy bar or Freeze control.
    assert 'id="ui-assets-missing"' in html
    assert "Shared ecosystem UI controls are not installed" in html
    app_js = (REPO / "dashboard" / "app.js").read_text()
    assert "ui-assets-missing" in app_js
    assert "window.EcosystemUIControls" in app_js


def test_privacy_erasure_names_the_step_up_store():
    text = (REPO / "PRIVACY.md").read_text()
    erasure = text[text.index("## 5. Data Retention & Erasure"):text.index("## 6.")]
    assert "CYBER_HARNESS_STEP_UP_PATH" in erasure
    assert "step_up_credentials.json" in erasure


def _contrast(hex_a: str, hex_b: str) -> float:
    def lum(h: str) -> float:
        h = h.lstrip("#")
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        chans = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in chans]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    a, b = lum(hex_a), lum(hex_b)
    return (max(a, b) + 0.05) / (min(a, b) + 0.05)


def test_dashboard_action_buttons_meet_text_contrast():
    """Apple HIG / WCAG AA: 4.5:1 for button labels (non-bold, under 18pt)."""
    import re

    css = (REPO / "dashboard" / "style.css").read_text()
    blocks = {
        name or "dark": dict(re.findall(r"(--[\w-]+):\s*(#[0-9a-fA-F]{3,6})\s*;", body))
        for name, body in re.findall(r':root:root(?:\[data-theme="(\w+)"\])?\s*\{([^}]*)\}', css)
    }
    assert set(blocks) == {"dark", "light", "contrast"}

    checked = 0
    for theme, own in blocks.items():
        variables = {**blocks["dark"], **own}
        for name, body in re.findall(r"\.(btn-[\w-]+)\s*\{([^}]*)\}", css):
            bg = re.search(r"background:\s*var\((--[\w-]+)\)", body)
            fg = re.search(r"(?<![-\w])color:\s*var\((--[\w-]+)\)", body)
            if not (bg and fg):
                continue
            ratio = _contrast(variables[bg.group(1)], variables[fg.group(1)])
            assert ratio >= 4.5, f"{theme} .{name}: {ratio:.2f}:1"
            checked += 1
        for surface in ("--bg-primary", "--bg-card", "--bg-card-alt"):
            for text in ("--text-primary", "--text-secondary", "--text-muted", "--accent", "--critical", "--high", "--medium", "--low"):
                assert _contrast(variables[surface], variables[text]) >= 4.5, f"{theme} {text} on {surface}"
    assert checked >= 15  # block, resolve, unblock, approve, deny in each theme


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")
@pytest.mark.parametrize("state, expected", [
    ({"last_received_from": "aegissiem"}, "is missing or cannot be watched. It is not needed while AegisSIEM"),
    ({"last_received_from": "file"}, "from the log file. The log file /x/syslog is missing or cannot be watched."),
    ({"last_received_at": None}, "The log file /x/syslog is missing or cannot be watched."),
    ({"last_received_from": "aegissiem", "available": True}, None),
    ({"last_received_from": "aegissiem", "source": "udp"}, None),
])
def test_the_dashboard_says_when_the_log_file_cannot_be_watched(state, expected):
    logs = {"source": "file", "path": "/x/syslog", "available": False, "since": "", "last_received_at": "now", **state}
    source = (REPO / "dashboard" / "app.js").read_text(encoding="utf-8")
    functions = "".join(
        "function " + name + source.split("function " + name)[1].split("\n}\n")[0] + "\n}\n"
        for name in ("sourceName", "routerLogStatus")
    )
    script = f"var timeAgo = function() {{ return 'just now'; }};{functions}console.log(routerLogStatus({json.dumps(logs)}))"
    text = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True, timeout=20).stdout
    if expected:
        assert expected in text
    else:
        assert "cannot be watched" not in text
