"""AegisSIEM Daemon - Main entry point.

Async event loop that:
1. Loads config from ~/.aegissiem-daemon/config.yml
2. Calls ensure-ollama.sh
3. Initializes Database, DetectionEngine, ResponsePipeline, HoneypotManager
4. Starts syslog file watcher (watchdog) or UDP listener
5. Processes events through detection -> response pipeline
6. Runs auto_block_loop as background task
7. Runs daily summary scheduler as background task
8. Serves HTTP API on port 8088 using aiohttp for the dashboard
9. Writes threat data as JSON to vault/threat-data/ directory
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Optional

import yaml
import aiohttp
from aiohttp import web
try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:  # pragma: no cover - optional when running UDP/API-only
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Observer = None  # type: ignore[assignment,misc]

from .db import Database
from .paths import asset_root, state_dir
from .detection import DetectionEngine
from .honeypot import HoneypotManager
from .models import ThreatEvent, ThreatStatus
from .redaction import redact_sensitive_data
from .response import UNMANAGED, ResponsePipeline
from .router_logs import FEED_SOURCE, ROUTER_LOG_EVENT, RouterLogIntake, read_batch
from .syslog_parser import parse_line

logger = logging.getLogger("aegissiem")

CONFIG_PATH = state_dir() / "config.yml"
VAULT_THREAT_DIR = state_dir() / "vault" / "threat-data"

NO_ROUTER = "No router is set up, so the address is only recorded. Nothing was blocked."

# Same limit as for a signed request. The Hub stops retrying well before this.
MAX_EVENT_AGE_SECONDS = 300
MAX_PROMPT_CHARS = 60_000
# Parts of a request that prove who sends it. They never go into a prompt.
SIGN_IN_FIELDS = ("step_up_token", "step_up_credential", "totp_code", "operator_id")


def load_config(path: Path = CONFIG_PATH) -> dict:
    """Load YAML configuration file."""
    if not path.exists():
        logger.warning("Config file not found at %s, using defaults", path)
        return {}
    with open(path) as f:
        return yaml.safe_load(f) or {}


def resolve_api_host(config: dict) -> str:
    """Address the HTTP API listens on; loopback unless LAN access is opted in.

    Order: AEGISSIEM_API_HOST, then ``api_host`` in config.yml, then the
    ecosystem-wide setting (ECOSYSTEM_BIND_HOST, or ECOSYSTEM_MODE=lan for all
    interfaces), then 127.0.0.1.
    """
    for value in (os.environ.get("AEGISSIEM_API_HOST"), config.get("api_host")):
        host = str(value or "").strip()
        if host:
            return host
    try:
        from .ecosystem_bridge import _ensure_ecosystem_paths

        _ensure_ecosystem_paths()
        from ecosystem_client.topology import bind_host
    except ImportError:
        return "127.0.0.1"
    return bind_host()


def resolve_geoip_lookup(config: dict) -> bool:
    """Whether attacker addresses may be sent to ip-api.com. Off unless opted in.

    AEGISSIEM_GEOIP_LOOKUP wins over ``geoip_lookup`` in config.yml. Only a clear
    yes turns it on, so a typo never starts sending addresses.
    """
    value = _geoip_env() or config.get("geoip_lookup")
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _geoip_env() -> str:
    return os.environ.get("AEGISSIEM_GEOIP_LOOKUP", "").strip()


def save_geoip_lookup(enabled: bool, path: Path) -> None:
    """Set ``geoip_lookup`` in config.yml and leave everything else as it is.

    Edits that one line rather than rewriting the file, so comments and layout
    survive. Raises ValueError, changing nothing, if that cannot be done safely.
    """
    path = Path(os.path.realpath(path))
    # Decode the bytes directly: text mode would rewrite Windows line endings.
    text = path.read_bytes().decode("utf-8") if path.exists() else ""
    newline = "\r\n" if "\r\n" in text else "\n"
    value = "true" if enabled else "false"

    def _set_value(match: re.Match) -> str:
        comment = match["comment"]
        return f"geoip_lookup: {value}" + (f"  {comment}" if comment else "")

    updated, found = re.subn(r"(?m)^geoip_lookup[ \t]*:[^#\r\n]*(?P<comment>#[^\r\n]*)?(?=\r?$)", _set_value, text)
    if not found:
        updated = text + (newline if text and not text.endswith("\n") else "") + f"geoip_lookup: {value}{newline}"

    try:
        before = yaml.safe_load(text) or {}
        safe = isinstance(before, dict) and yaml.safe_load(updated) == {**before, "geoip_lookup": enabled}
    except yaml.YAMLError:
        safe = False
    if not safe:
        raise ValueError("geoip_lookup could not be set without affecting the rest of the file")

    # Write beside it and swap, so a crash never leaves half a config file. A new
    # file is private to its owner; an existing one keeps its permissions.
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".config-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(updated)
        if path.exists():
            os.chmod(tmp, path.stat().st_mode & 0o7777)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def ensure_ollama(config: dict):
    """Call ensure-ollama.sh if configured."""
    script = config.get("ollama_script")
    if script and Path(script).exists():
        try:
            result = subprocess.run(
                [str(script)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if result.returncode == 0:
                logger.info("Ollama check passed")
            else:
                logger.warning("Ollama check failed: %s", result.stderr)
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
            logger.warning("Could not run ensure-ollama.sh: %s", e)


def write_threat_json(threats: list[dict], output_dir: Path = VAULT_THREAT_DIR):
    """Write threat data as JSON to vault/threat-data/ directory."""
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = output_dir / f"threats_{timestamp}.json"
    with open(path, "w") as f:
        json.dump(threats, f, indent=2, default=str)
    logger.info("Wrote threat data to %s", path)


# ── Syslog input ───────────────────────────────────────────────────

def _ingest_line(
    engine: DetectionEngine,
    pipeline: ResponsePipeline,
    line: str,
    intake: RouterLogIntake,
    source: str,
    router: str = "",
) -> None:
    """Store one syslog line and respond to any threat it reveals.

    ``source`` says how the line arrived, and ``router`` names the router if the
    sender knows it. Runs on the event-loop thread only: the SQLite connection
    belongs to it. Raises only if the line was not stored, so that it can be tried again.
    """
    if not line.strip():
        return
    event = parse_line(line)
    if event is None:
        intake.record(source, readable=False)
        return
    event.router = router or event.router
    is_new = intake.is_new(event, source)
    if is_new:
        try:
            engine.db.insert_log_event(event)
        except Exception:
            intake.forget(event, source)
            raise
    intake.record(source, readable=True)
    try:
        # A copy is still checked: the first one may have been forged to hide this one.
        for threat in engine.process_event(event, source, is_new=is_new):
            known = intake.earlier_report(event, threat, source)
            if known is not None:
                if source == FEED_SOURCE:
                    is_covered = _correct_report(engine.db, intake, known, threat)
                else:
                    # Without an id, storing the first alert is still to come or has failed
                    is_covered = known.id is not None or intake.correct_pending(known, {})
                if is_covered:
                    continue
                if source != FEED_SOURCE:
                    # AegisSIEM's alert could not be stored: keep what it said, but count
                    # the time to a block from now, as nobody has seen an alert yet
                    for name in ("timestamp", "router_name", "raw_log"):
                        setattr(threat, name, getattr(known, name))
                intake.remember_report(event, threat, source)
            intake.expect(threat)
            asyncio.ensure_future(intake.respond(threat, pipeline.handle_threat))
    except Exception:
        # The line itself may hold private data, so it is not logged.
        logger.exception("Could not check a syslog line for threats")


def _correct_report(db: Database, intake: RouterLogIntake, known: ThreatEvent, threat: ThreatEvent) -> bool:
    """Give the alert ``known`` the details of ``threat``, the same attack as AegisSIEM reports it.

    The lines behind ``known`` may have been forged, for example with a later time to
    put off the automatic block. False when ``threat`` needs an alert of its own,
    because ``known`` was already dealt with or could not be corrected.
    """
    if known.id is None:
        # Not stored yet, or storing it failed
        details = ("timestamp", "router_name", "raw_log", "auto_block_at")
        return intake.correct_pending(known, {name: getattr(threat, name) for name in details})
    try:
        return db.correct_threat(known.id, threat)
    except Exception:
        logger.exception("Could not correct threat #%s", known.id)
        return False


def _ingest_lines(
    engine: DetectionEngine,
    pipeline: ResponsePipeline,
    lines: list[tuple[str, str]],
    intake: RouterLogIntake,
    source: str,
) -> list[int]:
    """Ingest ``(line, router)`` pairs in order; one that fails does not stop the rest.

    Returns the positions of the lines that could not be stored.
    """
    failed = []
    for position, (line, router) in enumerate(lines):
        try:
            _ingest_line(engine, pipeline, line, intake, source, router)
        except Exception:
            # The line itself may hold private data, so it is not logged.
            logger.exception("Could not process a syslog line")
            failed.append(position)
    return failed


class SyslogFileHandler(FileSystemEventHandler):
    """Watchdog handler that tails a syslog file for new lines.

    Watchdog calls it on the observer's own thread. That thread only reads the
    file; the lines are handed to the event loop, which does all database work.
    """

    def __init__(
        self,
        engine: DetectionEngine,
        pipeline: ResponsePipeline,
        loop: asyncio.AbstractEventLoop,
        intake: Optional[RouterLogIntake] = None,
    ):
        super().__init__()
        self.engine = engine
        self.pipeline = pipeline
        self.loop = loop
        self.intake = intake or RouterLogIntake("file")
        self._position: int = 0
        self._file_id: Optional[tuple[int, int]] = None
        self._path: Optional[str] = None

    def set_file(self, path: str):
        self._path = path
        try:
            stat = Path(path).stat()
        except OSError:
            self._position, self._file_id = 0, None
        else:
            self._position, self._file_id = stat.st_size, (stat.st_dev, stat.st_ino)

    def on_modified(self, event):
        self._on_change(event, event.src_path)

    def on_created(self, event):
        self._on_change(event, event.src_path)

    def on_moved(self, event):
        self._on_change(event, event.dest_path)

    def _on_change(self, event, changed_path):
        # Only the log's own folder is watched, so the name identifies the file.
        # Full paths can differ: macOS reports /var/log as /private/var/log.
        if event.is_directory or not self._path:
            return
        if os.path.basename(os.fsdecode(changed_path)) == os.path.basename(self._path):
            self._read_new_lines()

    def _read_new_lines(self):
        try:
            with open(self._path, "rb") as f:
                stat = os.fstat(f.fileno())
                file_id = (stat.st_dev, stat.st_ino)
                # Rotated (a different file) or truncated (shorter than what was
                # already read): start again from the top.
                if file_id != self._file_id or stat.st_size < self._position:
                    self._position = 0
                self._file_id = file_id
                f.seek(self._position)
                data = f.read()
        except OSError:
            return

        # Leave a half-written last line for the next change.
        end = data.rfind(b"\n") + 1
        if not end:
            return
        self._position += end
        lines = [(line, "") for line in data[:end].decode(errors="replace").split("\n")]
        self.loop.call_soon_threadsafe(_ingest_lines, self.engine, self.pipeline, lines, self.intake, "file")


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    """UDP syslog receiver."""

    def __init__(
        self,
        engine: DetectionEngine,
        pipeline: ResponsePipeline,
        intake: Optional[RouterLogIntake] = None,
    ):
        self.engine = engine
        self.pipeline = pipeline
        self.intake = intake or RouterLogIntake("udp")

    def datagram_received(self, data: bytes, addr: tuple):
        _ingest_line(self.engine, self.pipeline, data.decode(errors="replace").strip(), self.intake, "udp")


# ── HTTP API (aiohttp) ─────────────────────────────────────────────

def _duration_to_seconds(raw: Any) -> tuple[int | None, bool]:
    if raw == "until_revoked":
        return None, True
    if isinstance(raw, (int, float)):
        return max(60, int(raw)), False
    s = str(raw or "30m").strip().lower()
    mapping = {"15m": 900, "30m": 1800, "1h": 3600, "4h": 14400}
    if s in mapping:
        return mapping[s], False
    if s.endswith("m") and s[:-1].isdigit():
        return max(60, int(s[:-1]) * 60), False
    if s.endswith("h") and s[:-1].isdigit():
        return max(60, int(s[:-1]) * 3600), False
    if s.isdigit():
        return max(60, int(s)), False
    return 1800, False


def ensure_shared_secret() -> None:
    """Create the shared ecosystem secret on a machine that has none yet.

    2FA sign-ins are signed with it. Call this once at startup, never per request.
    A secret file that already exists is left alone whatever is in it, because other
    apps and paired devices may depend on it. Problems are logged, never raised.
    """
    try:
        from .ecosystem_bridge import _ensure_ecosystem_paths

        _ensure_ecosystem_paths()
        from ecosystem_auth import tokens

        try:
            tokens.get_ecosystem_secret()
            return
        except RuntimeError:
            pass
        path = tokens.secret_file_path()
        if os.environ.get("ECOSYSTEM_HMAC_SECRET"):
            raise RuntimeError("the value of ECOSYSTEM_HMAC_SECRET is not allowed")
        if os.path.lexists(path):
            raise RuntimeError(f"{path} exists but has no usable secret in it, and was left as it is")
        # Keep the file private from the moment it is created.
        previous_umask = os.umask(0o077)
        try:
            tokens.ensure_ecosystem_secret()
        finally:
            os.umask(previous_umask)
        logger.info("Created the shared secret for this computer in %s", path)
    except Exception as exc:
        logger.warning(
            "No usable shared secret, so 2FA codes and everything that needs one will not work: %s", exc
        )


def _limit(request: web.Request, default: int = 100, maximum: int = 500) -> int:
    try:
        return max(1, min(int(request.query.get("limit", default)), maximum))
    except ValueError:
        return default


# Endings that only resolve inside a home network or a private overlay network.
_PRIVATE_SUFFIXES = (".local", ".lan", ".internal", ".home.arpa", ".localhost", ".ts.net")


def _request_hostname(request: web.Request) -> str:
    host = (request.headers.get("Host") or "").strip().lower()
    return host[1:].split("]", 1)[0] if host.startswith("[") else host.rsplit(":", 1)[0]


def _is_known_host(hostname: str, allowed: set[str]) -> bool:
    """False for a public name that is not in ``allowed_hosts``.

    A website can point its own name at this computer and then read the answers
    (DNS rebinding). It can't do that with an address or a private name.
    """
    try:
        ipaddress.ip_address(hostname.split("%")[0])
        return True
    except ValueError:
        return "." not in hostname or hostname.endswith(_PRIVATE_SUFFIXES) or hostname in allowed


def _is_loopback_request(request: web.Request) -> bool:
    if request.headers.get("X-Forwarded-For"):
        return False
    remote = str(request.remote or "").strip()
    if remote not in ("127.0.0.1", "::1", "localhost", ""):
        return False
    # Anti-DNS-rebinding: a rebound page still connects to loopback but sends the
    # attacker's own domain as Host. Require the Host header to name loopback, so
    # a rebinding page cannot reach the loopback-only bootstrap/Freeze routes.
    return _request_hostname(request) in ("", "127.0.0.1", "::1", "localhost")


def _is_cross_site_browser(request: web.Request) -> bool:
    """True when a browser marks this as a cross-site request (CSRF).

    Modern browsers send `Sec-Fetch-Site: cross-site|same-site` on forged cross-
    origin requests and `same-origin`/`none` for first-party ones. Non-browser
    callers (the HMAC peer, curl) send no such header, so this never blocks them.

    Some browsers (e.g. Safari < 16.4) omit Fetch Metadata, so when it is absent
    fall back to the Origin header: a cross-origin page's Origin is not our own
    loopback host. A request with neither header is treated as non-browser.
    """
    site = request.headers.get("Sec-Fetch-Site")
    if site:
        return site not in ("same-origin", "none")
    origin = request.headers.get("Origin")
    if origin:
        from urllib.parse import urlparse
        try:
            netloc = (urlparse(origin).netloc or "").lower()
        except Exception:
            return True
        # Same-origin only when the Origin's full host:port equals our own Host
        # header. Matching on hostname alone would let another loopback *port*
        # (a different local app the attacker controls) pass as same-site.
        host_header = (request.headers.get("Host") or "").strip().lower()
        return not (netloc and host_header and netloc == host_header)
    return False


async def _read_json_optional(request: web.Request) -> dict[str, Any]:
    if not request.can_read_body:
        return {}
    try:
        raw = await request.text()
        if not raw.strip():
            return {}
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


# Principal attributed to a request authenticated by the shared ecosystem HMAC
# secret. It identifies "some trusted peer", never a human operator.
_PEER_PRINCIPAL = "ecosystem-peer"


# The CommandReceiver mounted at POST /ecosystem/commands, or None when there is none.
COMMAND_RECEIVER = web.AppKey("command_receiver", object)


def create_api(
    db: Database,
    pipeline: ResponsePipeline,
    *,
    step_up_auth: Any = None,
    engine: Optional[DetectionEngine] = None,
    intake: Optional[RouterLogIntake] = None,
    allowed_hosts: tuple[str, ...] = (),
) -> web.Application:
    """Create the aiohttp web application with API routes, step-up auth, and policy controls.

    Pass the ``engine`` and ``intake`` that the direct log input uses, so router logs
    from the Hub add to the same counts and a line that arrives both ways counts once.
    """
    from .ecosystem_bridge import (
        _ensure_ecosystem_paths,
        get_step_up_auth,
        resolve_ui_asset_path,
    )

    _ensure_ecosystem_paths()
    import ecosystem_policy
    from ecosystem_auth.tokens import NonceStore, get_ecosystem_secret, verify_request

    step_up = step_up_auth or get_step_up_auth()
    # Empty with an ecosystem-policy older than 0.4.2, which does not have this error.
    store_errors = tuple(filter(None, [getattr(ecosystem_policy, "StepUpStoreError", None)]))

    @web.middleware
    async def report_unusable_store(request: web.Request, handler: Any) -> web.StreamResponse:
        """Say how to recover when the second-factor file cannot be used."""
        try:
            return await handler(request)
        except store_errors as exc:
            logger.error("%s: %s", exc, step_up.store_path)
            hint = "Try again. If it keeps happening, check the file named in the log."
            if "damaged" in str(exc):  # a locked or unreadable file still holds good credentials
                hint = "Restore the file named in the log from a backup, or move it away to enroll again."
            return web.json_response({"detail": f"{exc}. {hint}"}, status=503)

    @web.middleware
    async def reject_forged_browser_requests(request: web.Request, handler: Any) -> web.StreamResponse:
        """No other website may change state here. Signed peers and curl send neither header."""
        if request.method not in ("GET", "HEAD", "OPTIONS") and _is_cross_site_browser(request):
            return web.json_response({"detail": "cross-site request refused"}, status=403)
        return await handler(request)

    known_hosts = {str(name).strip().lower() for name in allowed_hosts}

    @web.middleware
    async def refuse_unknown_hosts(request: web.Request, handler: Any) -> web.StreamResponse:
        hostname = _request_hostname(request)
        if not _is_known_host(hostname, known_hosts):
            return web.json_response(
                {"detail": f"Unknown host name {hostname}. Add it to allowed_hosts in config.yml to use it."},
                status=421,
            )
        return await handler(request)

    async def add_security_headers(request: web.Request, response: web.StreamResponse) -> None:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )

    app = web.Application(middlewares=[refuse_unknown_hosts, reject_forged_browser_requests, report_unusable_store])
    app.on_response_prepare.append(add_security_headers)
    nonce_store = NonceStore(ttl_seconds=600)
    policy_engine = pipeline.policy_engine
    engine = engine or DetectionEngine(db)
    intake = intake or RouterLogIntake("off")
    # Non-empty once the legacy-authenticator warning has been logged for this app.
    _legacy_bootstrap_warned: list[bool] = []

    def _verify_hmac_peer(request: web.Request, body: dict[str, Any] | None) -> bool:
        sig = request.headers.get("X-Ecosystem-Signature")
        ts = request.headers.get("X-Ecosystem-Timestamp")
        nonce = request.headers.get("X-Ecosystem-Nonce")
        if not (sig and ts and nonce):
            return False
        try:
            secret = get_ecosystem_secret()
        except Exception:
            return False
        return verify_request(
            method=request.method,
            url=str(request.rel_url),
            secret=secret,
            signature=sig,
            timestamp=ts,
            nonce=nonce,
            body=body if body else None,
            nonce_store=nonce_store,
        )

    def _is_signed_event(event: dict[str, Any]) -> bool:
        """True for a recent event that carries its own signature.

        That is how the Hub's event bus delivers: it signs the event, not the request.
        A signed event could be sent again, so accept one only where that is harmless.
        """
        try:
            from ecosystem_client.contracts import verify_event_envelope

            recent = abs(time.time() - float(event["timestamp"])) <= MAX_EVENT_AGE_SECONDS
            return recent and verify_event_envelope(event, get_ecosystem_secret())
        except Exception:
            return False

    def _require_shared_secret() -> None:
        """Answer 503 when sign-ins cannot be signed or checked.

        Call it before checking a code: the check uses the code up.
        """
        if step_up_auth is not None:
            return  # the caller's authenticator may bring its own signing key
        try:
            get_ecosystem_secret()
        except RuntimeError:
            detail = (
                "2FA codes cannot be checked because this computer has no usable shared secret. "
                "The daemon's log says why."
            )
            raise web.HTTPServiceUnavailable(
                text=json.dumps({"detail": detail}), content_type="application/json"
            ) from None

    def _authenticate_privileged(
        request: web.Request,
        body: dict[str, Any],
        *,
        required_scope: str = "policy_admin",
    ) -> tuple[str, str, str | None] | None:
        """Verify either HMAC peer signature OR operator step-up (TOTP / Passkey / Device-Key)."""
        if _verify_hmac_peer(request, body):
            # The signature proves possession of the shared ecosystem secret, not a
            # specific peer, so attribute to a fixed trusted-peer principal rather
            # than the spoofable client-supplied X-Ecosystem-Key-Id header.
            return (_PEER_PRINCIPAL, "device_key", None)

        token = (
            str(body.get("step_up_token") or request.headers.get("X-Ecosystem-Step-Up") or "").strip()
        )
        if token:
            _require_shared_secret()
            claims = step_up.verify_step_up_token(token, required_scope=required_scope)
            if claims:
                return (str(claims["sub"]), str(claims["amr"]), token)

        operator_id = str(body.get("operator_id") or "admin").strip()
        totp_code = str(body.get("totp_code") or body.get("step_up_credential") or "").strip()
        if totp_code and len(totp_code) == 6 and totp_code.isdigit():
            _require_shared_secret()
            issued = step_up.verify_totp_and_issue_token(operator_id, totp_code, scope=required_scope)
            if issued:
                return (operator_id, "totp", str(issued["step_up_token"]))
        return None

    async def get_status(request: web.Request) -> web.Response:
        aggregated = db.get_threats_aggregated()
        blocked = db.get_blocked_ips()
        # True totals from the DB, not len() of a 1000-row page, and the honeypot
        # figure is an actual 24h window rather than "up to 1000 events ever".
        profile_count = db.count_profiles()
        active_profiles = db.count_active_profiles()
        honeypot_events_24h = db.count_honeypot_events(hours=24)
        pending_approvals = db.get_pending_approvals()
        by_status = aggregated.get("by_status", {}) if isinstance(aggregated, dict) else {}
        return web.json_response({
            "status": "running",
            "threats": aggregated,
            "open_threats": by_status.get("open", 0),
            "blocked_count": len(blocked),
            "blocked_ips": sum(b.router_name != UNMANAGED for b in blocked),
            "recorded_only": sum(b.router_name == UNMANAGED for b in blocked),
            "router_configured": bool(pipeline.router_host),
            "profile_count": profile_count,
            "active_profiles": active_profiles,
            "honeypot_events_24h": honeypot_events_24h,
            "pending_approvals": len(pending_approvals),
            "policy": policy_engine.export_state(),
            "router_logs": intake.status(),
            "timestamp": datetime.utcnow().isoformat(),
        })

    async def get_threats(request: web.Request) -> web.Response:
        status_filter = request.query.get("status")
        limit = _limit(request)
        severities = [s for s in request.query.get("severity", "").upper().split(",") if s]
        threats = db.get_threats(status=status_filter, limit=limit, severities=severities)
        return web.json_response([t.model_dump(mode="json") for t in threats])

    async def post_block_threat(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        auth_info = _authenticate_privileged(request, body)
        if auth_info is None:
            return web.json_response(
                {"status": "unauthorized", "detail": "HMAC service signature or TOTP step-up required"},
                status=401,
            )
        threat_id = int(request.match_info["id"])
        result = await pipeline.block_threat(threat_id)
        if result == "blocked":
            return web.json_response({"status": "blocked", "threat_id": threat_id})
        if result == "recorded_only":
            return web.json_response({"status": "recorded_only", "threat_id": threat_id, "detail": NO_ROUTER})
        if result == "pending_approval":
            # Not a failure: the block is held for operator approval. 202 so the
            # dashboard shows "pending" rather than reporting an error and retrying.
            return web.json_response(
                {"status": "pending_approval", "threat_id": threat_id,
                 "detail": "Block requires operator approval; a checkpoint was created"},
                status=202,
            )
        # Freeze takes precedence over the generic denial: when Freeze is active the
        # PolicyEngine returns "denied", but a 409 "frozen" is the accurate response.
        if policy_engine.export_state().get("frozen"):
            return web.json_response(
                {"status": "frozen", "detail": "Ecosystem Freeze is active; mutating blocks are suspended"},
                status=409,
            )
        if result == "denied":
            return web.json_response(
                {"status": "denied", "threat_id": threat_id, "detail": "Blocked by PolicyEngine"},
                status=403,
            )
        return web.json_response({"status": "failed", "threat_id": threat_id}, status=500)

    async def post_resolve_threat(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        if not _is_loopback_request(request) and _authenticate_privileged(request, body) is None:
            return web.json_response({"status": "unauthorized"}, status=401)
        threat_id = int(request.match_info["id"])
        if db.get_threat(threat_id) is None:
            return web.json_response({"status": "not_found", "threat_id": threat_id}, status=404)
        db.update_threat_status(threat_id, ThreatStatus.resolved)
        return web.json_response({"status": "resolved", "threat_id": threat_id})

    async def get_profiles(request: web.Request) -> web.Response:
        limit = _limit(request)
        profiles = db.get_profiles(limit=limit)
        return web.json_response([p.model_dump(mode="json") for p in profiles])

    def _geoip_setting() -> dict[str, bool]:
        return {"enabled": pipeline.geoip_lookup, "locked_by_env": bool(_geoip_env())}

    async def get_geoip_setting(request: web.Request) -> web.Response:
        return web.json_response(_geoip_setting())

    async def post_geoip_setting(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        if _is_cross_site_browser(request):
            return web.json_response({"detail": "Cross-site request rejected"}, status=403)
        enabled = body.get("enabled")
        if not isinstance(enabled, bool):
            return web.json_response({"detail": "enabled must be true or false"}, status=400)
        if _geoip_env():
            return web.json_response(
                {"detail": "Set by AEGISSIEM_GEOIP_LOOKUP in the daemon's environment; change it there"},
                status=409,
            )
        auth_info = _authenticate_privileged(request, body)
        if auth_info is None:
            return web.json_response(
                {"detail": "Valid TOTP 2FA, Passkey, or Device-Key step-up required to change GeoIP lookups"},
                status=401,
            )
        try:
            save_geoip_lookup(enabled, CONFIG_PATH)
        except (OSError, ValueError) as exc:
            logger.error("Could not save the GeoIP setting: %s", exc)
            return web.json_response(
                {"detail": f"Could not save the setting. Set geoip_lookup in {CONFIG_PATH} by hand"}, status=500
            )
        pipeline.geoip_lookup = enabled
        logger.info("GeoIP lookups turned %s by %s", "on" if enabled else "off", auth_info[0])
        return web.json_response(_geoip_setting())

    async def get_honeypot_events(request: web.Request) -> web.Response:
        limit = _limit(request)
        events = db.get_honeypot_events(limit=limit)
        return web.json_response([e.model_dump(mode="json") for e in events])

    async def get_approvals(request: web.Request) -> web.Response:
        pipeline.approval_manager.expire_due()
        pending = db.get_pending_approvals()
        profiles_by_id = {p.id: p for p in db.get_profiles(limit=500) if p.id is not None}
        payload = []
        for a in pending:
            prof = profiles_by_id.get(a.profile_id)
            payload.append({
                "id": a.id,
                "profile_id": a.profile_id,
                "action": a.action,
                "checkpoint": a.action,
                "status": a.status,
                "reason": a.summary,
                "summary": a.summary,
                "created_at": a.created_at.isoformat(),
                "profile_summary": {
                    "ip": prof.ip,
                    "escalation_level": getattr(prof.escalation_level, "value", prof.escalation_level),
                    "total_attempts": prof.total_attempts,
                    "country": prof.country,
                } if prof else {},
            })
        return web.json_response(payload)

    async def post_approve(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        auth_info = _authenticate_privileged(request, body)
        if auth_info is None:
            return web.json_response(
                {"status": "unauthorized", "detail": "Step-up TOTP/Passkey or signed peer auth required to approve"},
                status=401,
            )
        operator_id, auth_method, token = auth_info
        approval_id = int(request.match_info["id"])
        success = pipeline.approval_manager.approve(
            approval_id,
            step_up_token=token,
            resolved_by=operator_id,
            auth_method=auth_method,
            note=str(body.get("note") or ""),
        )
        if success:
            result = await pipeline.carry_out(approval_id)
            detail = {
                "recorded_only": NO_ROUTER,
                "denied": "Approved, but the policy does not allow the block any more. Nothing was blocked.",
                "failed": "Approved, but it could not be carried out. The log says why.",
            }.get(result)
            return web.json_response(
                {"status": "approved", "id": approval_id, "result": result, **({"detail": detail} if detail else {})}
            )
        if policy_engine.export_state().get("frozen"):
            return web.json_response(
                {"status": "frozen", "detail": "Cannot approve actions while Ecosystem Freeze is active"},
                status=409,
            )
        return web.json_response({"status": "not_found_or_not_pending"}, status=404)

    async def post_deny(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        auth_info = _authenticate_privileged(request, body)
        if auth_info is None:
            return web.json_response(
                {"status": "unauthorized", "detail": "Step-up TOTP/Passkey or signed peer auth required to deny"},
                status=401,
            )
        operator_id, auth_method, token = auth_info
        approval_id = int(request.match_info["id"])
        success = pipeline.approval_manager.deny(
            approval_id,
            step_up_token=token,
            resolved_by=operator_id,
            auth_method=auth_method,
            note=str(body.get("note") or ""),
        )
        if success:
            return web.json_response({"status": "denied", "id": approval_id})
        return web.json_response({"status": "not_found_or_not_pending"}, status=404)

    async def get_blocked(request: web.Request) -> web.Response:
        blocked = db.get_blocked_ips()
        out = []
        for b in blocked:
            d = b.model_dump(mode="json")
            d.setdefault("router", b.router_name)
            d["enforced"] = b.router_name != UNMANAGED
            out.append(d)
        return web.json_response(out)

    async def post_unblock(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        auth_info = _authenticate_privileged(request, body)
        if auth_info is None:
            return web.json_response(
                {"status": "unauthorized", "detail": "Step-up TOTP/Passkey or signed peer auth required to unblock"},
                status=401,
            )
        raw_id = request.match_info["id"]
        target_ip = raw_id
        if raw_id.isdigit():
            for b in db.get_blocked_ips(active_only=False):
                if b.id == int(raw_id):
                    target_ip = b.ip
                    break
        # Never pass an unvalidated path segment to the router SSH unblock: a
        # value with shell metacharacters would execute on the router's account.
        # Only a well-formed, unscoped IP in canonical form is ever forwarded
        # (a scoped IPv6 such as fe80::1%eth0 would carry a '%scope' suffix).
        try:
            _addr = ipaddress.ip_address(target_ip)
        except ValueError:
            return web.json_response(
                {"status": "error", "detail": "Invalid IP address"}, status=400
            )
        if getattr(_addr, "scope_id", None):
            return web.json_response(
                {"status": "error", "detail": "Scoped IP addresses are not accepted"}, status=400
            )
        # The DB row is matched by the string it was stored under (which may not
        # be in canonical form); the router only ever sees the validated address.
        stored_ip = target_ip
        target_ip = _addr.compressed
        if not await pipeline.unblock(target_ip, db_ip=stored_ip):
            return web.json_response(
                {
                    "status": "error",
                    "detail": "Router did not confirm removal; IP remains blocked",
                    "ip": target_ip,
                },
                status=502,
            )
        return web.json_response({"status": "unblocked", "ip": target_ip})

    # ── Policy & Step-Up Routes ─────────────────────────────────────

    async def get_policy_state(request: web.Request) -> web.Response:
        return web.json_response(policy_engine.export_state())

    async def post_policy_freeze(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        # Reject cross-site browser requests so a malicious page cannot trigger a
        # Freeze (DoS) via a simple cross-origin POST to the loopback endpoint.
        if _is_cross_site_browser(request):
            return web.json_response({"detail": "Cross-site request rejected"}, status=403)
        # Allow loopback, an HMAC peer, OR an authenticated operator step-up so a
        # remote operator with a valid TOTP/passkey can Freeze (previously remote
        # operators got 401 even with a valid factor).
        try:
            auth_info = _authenticate_privileged(request, body)
        except (web.HTTPServiceUnavailable, *store_errors):
            # Freeze needs no sign-in on this machine, so it must not fail for one.
            if not _is_loopback_request(request):
                raise
            auth_info = None
        if not _is_loopback_request(request) and auth_info is None:
            return web.json_response({"detail": "Authentication required for remote Freeze"}, status=401)
        # Attribute the audit record to the authenticated identity, never a
        # client-supplied initiated_by (which would let a caller spoof attribution).
        # Only an unauthenticated loopback caller falls back to a fixed label.
        initiated_by = auth_info[0] if auth_info is not None else "loopback-operator"
        state = policy_engine.freeze(
            initiated_by=initiated_by,
            channel=str(body.get("channel") or "dashboard"),
            reason=str(body.get("reason") or "Emergency Freeze triggered from AegisSIEM Daemon"),
            acknowledged_devices=["aegissiem_daemon"],
        )
        return web.json_response(state)

    async def post_policy_resume(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        auth_info = _authenticate_privileged(request, body)
        if auth_info is None:
            return web.json_response(
                {"detail": "Valid TOTP 2FA, Passkey, or Device-Key step-up required to Resume from Freeze"},
                status=401,
            )
        operator_id, auth_method, _ = auth_info
        state = policy_engine.resume(
            operator_id=operator_id,
            auth_method=auth_method,
            reason=str(body.get("reason") or "Operator resumed normal operation"),
        )
        return web.json_response(state)

    async def post_policy_restrictions_off(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        auth_info = _authenticate_privileged(request, body)
        if auth_info is None:
            return web.json_response(
                {"detail": "Valid TOTP 2FA, Passkey, or Device-Key step-up required for Restrictions: Off"},
                status=401,
            )
        operator_id, auth_method, _ = auth_info
        scope = body.get("scope") if isinstance(body.get("scope"), dict) else {}

        def _scope_list(key: str, default: list[str]) -> list[str] | None:
            # A scope field must be a JSON array. A bare string would otherwise be
            # list()-expanded into individual characters, silently producing a
            # grant scoped to one-letter app/device names.
            val = scope.get(key)
            if val is None:
                return default
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                return None
            return val

        apps = _scope_list("apps", ["aegissiem_daemon"])
        devices = _scope_list("devices", ["local"])
        action_classes = _scope_list("action_classes", ["investigate", "contain"])
        if apps is None or devices is None or action_classes is None:
            return web.json_response(
                {"detail": "scope.apps / scope.devices / scope.action_classes must be arrays of strings"},
                status=400,
            )
        dur_sec, until_rev = _duration_to_seconds(
            "until_revoked" if body.get("until_revoked") else body.get("duration", "30m")
        )
        try:
            state = policy_engine.activate_restrictions_off(
                issued_by=operator_id,
                auth_method=auth_method,
                reason=str(body.get("reason") or ""),
                apps=apps,
                devices=devices,
                action_classes=action_classes,
                duration_seconds=dur_sec,
                until_revoked=until_rev,
                applied_devices=["aegissiem_daemon"],
            )
            return web.json_response(state)
        except (ValueError, PermissionError) as exc:
            return web.json_response({"detail": str(exc)}, status=400)

    async def post_policy_restrictions_on(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        if _is_cross_site_browser(request):
            return web.json_response({"detail": "Cross-site request rejected"}, status=403)
        if not _is_loopback_request(request) and _authenticate_privileged(request, body) is None:
            return web.json_response({"detail": "Authentication required"}, status=401)
        state = policy_engine.restore_restrictions_on(
            actor=str(body.get("actor") or "cyber-agents-operator"),
            reason=str(body.get("reason") or "Restored conservative policy"),
        )
        return web.json_response(state)

    async def post_totp_enroll(request: web.Request) -> web.Response:
        if not _is_loopback_request(request):
            return web.json_response({"detail": "TOTP enrollment restricted to loopback"}, status=403)
        body = await _read_json_optional(request)
        operator_id = str(body.get("operator_id") or "admin").strip()
        if not operator_id or operator_id == _PEER_PRINCIPAL:
            # Reserved: an operator with the peer's principal name would be
            # indistinguishable from the signed peer in authorization and audit.
            return web.json_response({"detail": "Invalid operator_id"}, status=400)
        existing = step_up.has_enrolled_factors(operator_id)
        # Only the very first factor on a fresh store is loopback-only bootstrap.
        # Once bootstrapped, EVERY enrollment requires current step-up, not merely
        # loopback: rotating any operator, enrolling a new operator, or adding a
        # TOTP factor to an operator that already holds a passkey/device key.
        _any_enrolled = getattr(step_up, "has_any_enrolled_operator", None)
        legacy_authenticator = not callable(_any_enrolled)
        if legacy_authenticator:
            # An ecosystem-policy without the store-wide query cannot prove the
            # store is empty: probing only the target and "admin" misses any other
            # enrolled operator, and would hand an unauthenticated loopback caller
            # a fresh "admin" secret. Fail closed — never treat this as first boot.
            if not _legacy_bootstrap_warned:
                _legacy_bootstrap_warned.append(True)
                logger.warning(
                    "ecosystem-policy lacks StepUpAuthenticator.has_any_enrolled_operator; "
                    "unauthenticated first-boot TOTP enrolment is disabled until appEcosystem is upgraded"
                )
            first_boot = False
        else:
            first_boot = not _any_enrolled()

        if not first_boot:
            auth_info = _authenticate_privileged(request, body)
            if auth_info is None:
                if existing.get("totp"):
                    return web.json_response(
                        {"detail": "TOTP already enrolled; provide current step-up to rotate"},
                        status=401,
                    )
                detail = "Enrollment requires current step-up authorization once the system is bootstrapped"
                if legacy_authenticator:
                    detail = (
                        "Cannot verify that the step-up store is empty: this ecosystem-policy "
                        "build lacks has_any_enrolled_operator. Upgrade appEcosystem, or "
                        "authenticate with an existing step-up factor."
                    )
                return web.json_response({"detail": detail}, status=403)

            # Being authenticated is not enough.
            principal = auth_info[0]
            if principal == _PEER_PRINCIPAL:
                # The shared-secret peer is not a human operator and gets no say
                # over human step-up factors: it may neither rotate one nor mint a
                # new operator (which it could then use to create "admin" and
                # inherit the recovery privilege below).
                return web.json_response(
                    {"detail": "Step-up factors can only be enrolled by an operator with step-up, not a signed peer"},
                    status=403,
                )
            # A factor may only be replaced by its owner, or by "admin" as the
            # recovery path. Otherwise any operator could rotate someone else's
            # TOTP, receive the new secret, and lock them out.
            if any(existing.values()) and principal not in (operator_id, "admin"):
                return web.json_response(
                    {"detail": "Only the operator themself or admin may rotate an enrolled factor"},
                    status=403,
                )
        enrolled = step_up.enroll_totp(operator_id, issuer="AegisSIEM-Daemon")
        return web.json_response(enrolled)

    async def post_totp_verify(request: web.Request) -> web.Response:
        body = await _read_json_optional(request)
        operator_id = str(body.get("operator_id") or "admin").strip()
        code = str(body.get("totp_code") or "").strip()
        _require_shared_secret()
        issued = step_up.verify_totp_and_issue_token(operator_id, code)
        if not issued:
            return web.json_response({"detail": "Invalid or replayed TOTP code"}, status=401)
        return web.json_response(issued)

    async def post_ecosystem_event(request: web.Request) -> web.Response:
        """Receive mesh events from the ecosystem hub.

        Requires a valid HMAC-signed ecosystem peer request (even on loopback) so
        that an unauthenticated local process or test run cannot freeze the live
        daemon. Resume is intentionally NOT auto-applied — leaving Freeze requires
        operator step-up via /api/policy/resume. "Restrictions: Off" is not applied
        either, and the hub is told so.

        Router logs may instead be signed as an event, which is how the Hub's bus
        delivers them. Sending such an event again does nothing: its batch is known.
        """
        body = await _read_json_optional(request)
        # A malicious page could POST {"type":"policy.freeze"} to this loopback
        # route; reject cross-site browser requests first.
        if _is_cross_site_browser(request):
            return web.json_response({"detail": "Cross-site request rejected"}, status=403)
        etype = str(body.get("type") or body.get("event_type") or "")
        if not _verify_hmac_peer(request, body) and not (etype == ROUTER_LOG_EVENT and _is_signed_event(body)):
            return web.json_response(
                {"detail": "Signed ecosystem peer authentication required for mesh events"},
                status=401,
            )
        if etype == ROUTER_LOG_EVENT:
            try:
                batch_id, lines = read_batch(body.get("data"))
            except ValueError as exc:
                return web.json_response({"detail": str(exc)}, status=400)
            todo = intake.unfinished_lines(batch_id, len(lines))
            failed = _ingest_lines(engine, pipeline, [lines[i] for i in todo], intake, FEED_SOURCE)
            intake.finish_batch(batch_id, [todo[i] for i in failed])
            if failed:
                # The Hub then sends the batch again, and only these lines are processed.
                return web.json_response({"detail": f"{len(failed)} lines could not be stored"}, status=503)
            return web.json_response({"status": "ok"})
        data = body.get("data") if isinstance(body.get("data"), dict) else body
        if etype in ("policy.freeze", "ecosystem.freeze", "containment.freeze"):
            policy_engine.freeze(
                initiated_by=str(data.get("initiated_by") or "ecosystem-hub"),
                channel="ecosystem_mesh",
                reason=str(data.get("reason") or "Mesh Freeze propagated from the ecosystem hub"),
                acknowledged_devices=["aegissiem_daemon"],
            )
            logger.warning("Applied mesh Freeze from hub event '%s'", etype)
            return web.json_response({"status": "frozen"})
        if etype == "policy.restrictions_changed":
            # The Hub lists every app that answers with success as following its setting.
            # This daemon keeps its own: a message from the network must not loosen its rules.
            own = policy_engine.export_state()["restrictions"]
            if own != "on" or data.get("restrictions") != "on":
                return web.json_response(
                    {"status": "not_applied",
                     "detail": "This daemon keeps its own restrictions; change them in its dashboard"},
                    status=409,
                )
            return web.json_response({"status": "ok"})
        logger.debug("Ignoring non-actionable mesh event '%s'", etype)
        return web.json_response({"status": "ok"})

    async def serve_ui_asset(request: web.Request) -> web.StreamResponse:
        name = request.match_info["name"]
        asset = resolve_ui_asset_path(name)
        if asset is None:
            return web.Response(status=404, text="UI asset not found")
        ctype = "application/javascript" if name.endswith(".js") else "text/css"
        return web.FileResponse(asset, headers={"Content-Type": ctype})

    async def serve_ui_font(request: web.Request) -> web.StreamResponse:
        name = request.match_info["name"]
        asset = resolve_ui_asset_path(f"fonts/{name}")
        if asset is None:
            return web.Response(status=404, text="Font asset not found")
        return web.FileResponse(asset, headers={"Content-Type": "font/woff2"})

    async def serve_dashboard_index(request: web.Request) -> web.StreamResponse:
        dash_dir = asset_root() / "dashboard"
        return web.FileResponse(dash_dir / "index.html")

    async def post_analyze(request: web.Request) -> web.Response:
        """LLM-powered security analysis via Ollama.

        Accepts two calling conventions:
        - command_router: {"project", "capability", ...context}
        - llm_service:    {"prompt", "context"}
        """
        body = await _read_json_optional(request)
        if not _is_loopback_request(request) and _authenticate_privileged(request, body) is None:
            return web.json_response({"status": "unauthorized", "error": "sign-in required"}, status=401)

        # Build the prompt from whichever format was sent
        prompt = body.get("prompt")
        if not prompt:
            capability = body.get("capability", "threat_analysis")
            project = body.get("project", "")
            context_data = {k: v for k, v in body.items() if k not in ("project", "capability", *SIGN_IN_FIELDS)}
            prompt = (
                f"You are a security analyst. Perform {capability} "
                f"for project '{project}'.\n\nContext:\n{json.dumps(context_data, indent=2)}"
            )

        context = body.get("context", "")
        if context:
            prompt = f"{prompt}\n\nAdditional context:\n{context}"

        # Add recent threat context from DB
        recent_threats = db.get_threats(limit=10)
        if recent_threats:
            threat_summary = "\n".join(
                f"- [{t.severity.value}] {t.threat_type} from {t.source_ip}"
                for t in recent_threats
            )
            prompt += f"\n\nRecent threats:\n{threat_summary}"

        # The provider can be a cloud service.
        prompt, _ = redact_sensitive_data(prompt[:MAX_PROMPT_CHARS])

        # Route through the ecosystem provider router rather than calling Ollama
        # directly, so a user who enabled Claude/Gemini/OpenAI in the shared AI
        # profile actually gets that provider. Ollama stays the default.
        # The response shape is unchanged — command_router and llm_service
        # both consume {"status", "result", "model", "source"}.
        from .llm_backend import AnalysisUnavailable, analyze as _analyze

        try:
            text, model, provider = await _analyze(prompt)
        except AnalysisUnavailable as e:
            return web.json_response(
                {"status": "error", "error": str(e)},
                status=503,
            )
        except Exception as e:
            logger.error("Analyze endpoint failed: %s", e.__class__.__name__)
            return web.json_response(
                {"status": "error", "error": "analysis failed"},
                status=500,
            )

        # Surface the model-capability verdict. The local fallback can silently
        # land on a model too small to be trusted for security findings, and the
        # user never chose it — so it must travel with the answer, not sit in a
        # log nobody reads.
        from .llm_backend import last_capability

        payload = {
            "status": "ok",
            "result": text,
            "model": model,
            "source": "harness",
            "provider": provider,
        }
        cap = last_capability()
        if cap and cap.get("warning"):
            payload["capability_warning"] = cap["warning"]
            payload["capability_level"] = cap.get("level")
        return web.json_response(payload)

    async def get_triage_runs(request: web.Request) -> web.Response:
        threat_id_raw = request.query.get("threat_id")
        threat_id_filter: int | None = None
        if threat_id_raw:
            try:
                threat_id_filter = int(threat_id_raw)
            except ValueError:
                return web.json_response({"error": "invalid threat_id"}, status=400)
        try:
            limit = max(1, min(int(request.query.get("limit", "50")), 200))
        except ValueError:
            limit = 50
        runs = db.list_triage_runs(threat_id=threat_id_filter, limit=limit)
        return web.json_response({"runs": runs})

    async def get_triage_run_detail(request: web.Request) -> web.Response:
        try:
            run_id = int(request.match_info["id"])
        except ValueError:
            return web.json_response({"error": "invalid run id"}, status=400)
        run = db.get_triage_run(run_id)
        if not run:
            return web.json_response({"error": "triage run not found"}, status=404)
        return web.json_response(run)

    async def get_triage_run_handoff(request: web.Request) -> web.Response:
        try:
            run_id = int(request.match_info["id"])
        except ValueError:
            return web.json_response({"error": "invalid run id"}, status=400)
        run = db.get_triage_run(run_id)
        if not run:
            return web.json_response({"error": "triage run not found"}, status=404)
        fmt = request.query.get("format", "json").lower()
        from .triage_engine import build_authority_handoff_profile

        if fmt == "markdown":
            md = build_authority_handoff_profile(run, output_format="markdown")
            return web.Response(
                text=str(md),
                content_type="text/markdown",
                headers={"Content-Disposition": f'attachment; filename="incident-handoff-{run_id}.md"'},
            )
        profile = build_authority_handoff_profile(run, output_format="json")
        return web.json_response(profile)

    app.router.add_get("/api/status", get_status)
    app.router.add_get("/api/threats", get_threats)
    app.router.add_get("/api/triage/runs", get_triage_runs)
    app.router.add_get("/api/triage/runs/{id}", get_triage_run_detail)
    app.router.add_get("/api/triage/runs/{id}/handoff", get_triage_run_handoff)
    app.router.add_post(r"/api/threats/{id:\d+}/block", post_block_threat)
    app.router.add_post(r"/api/threats/{id:\d+}/resolve", post_resolve_threat)
    app.router.add_get("/api/profiles", get_profiles)
    app.router.add_get("/api/settings/geoip", get_geoip_setting)
    app.router.add_post("/api/settings/geoip", post_geoip_setting)
    app.router.add_get("/api/honeypot/events", get_honeypot_events)
    app.router.add_get("/api/approvals", get_approvals)
    app.router.add_post(r"/api/approvals/{id:\d+}/approve", post_approve)
    app.router.add_post(r"/api/approvals/{id:\d+}/deny", post_deny)
    app.router.add_get("/api/blocked", get_blocked)
    app.router.add_post("/api/blocked/{id}/unblock", post_unblock)
    app.router.add_get("/api/policy/state", get_policy_state)
    app.router.add_post("/api/policy/freeze", post_policy_freeze)
    app.router.add_post("/api/policy/resume", post_policy_resume)
    app.router.add_post("/api/policy/restrictions/off", post_policy_restrictions_off)
    app.router.add_post("/api/policy/restrictions/on", post_policy_restrictions_on)
    app.router.add_post("/api/auth/step-up/totp/enroll", post_totp_enroll)
    app.router.add_post("/api/auth/step-up/totp/verify", post_totp_verify)
    app.router.add_post("/ecosystem/events", post_ecosystem_event)

    # Hub commands (POST /ecosystem/commands), mounted only with a valid ecosystem
    # secret. The receiver checks the signature, runs this daemon's own policy
    # engine and confirms any approval with the hub before a handler runs.
    command_receiver = None
    try:
        from .ecosystem_commands import build_receiver
        from ecosystem_hub.command_adapters import build_aiohttp_handler

        command_receiver = build_receiver(db, pipeline.honeypot, policy_engine=policy_engine)
        if command_receiver is not None:
            app.router.add_post("/ecosystem/commands", build_aiohttp_handler(command_receiver))
    except ImportError as exc:  # an appecosystem-hub older than 0.2.0: run without the route
        logger.warning("Hub commands are unavailable (appecosystem-hub>=0.2.0 needed): %s", exc)
    app[COMMAND_RECEIVER] = command_receiver
    app.router.add_get("/ui/{name}", serve_ui_asset)
    app.router.add_get("/ui/fonts/{name}", serve_ui_font)
    dash_dir = asset_root() / "dashboard"

    async def redirect_to_dashboard(request: web.Request) -> web.Response:
        raise web.HTTPFound("/dashboard/")

    async def serve_dashboard_style(request: web.Request) -> web.StreamResponse:
        return web.FileResponse(dash_dir / "style.css")

    async def serve_dashboard_script(request: web.Request) -> web.StreamResponse:
        return web.FileResponse(dash_dir / "app.js")

    app.router.add_get("/", redirect_to_dashboard)
    app.router.add_get("/dashboard", redirect_to_dashboard)
    app.router.add_get("/dashboard/", serve_dashboard_index)
    app.router.add_get("/favicon.ico", lambda req: web.Response(status=204))
    app.router.add_get("/style.css", serve_dashboard_style)
    app.router.add_get("/app.js", serve_dashboard_script)
    if dash_dir.is_dir():
        app.router.add_static("/dashboard/", dash_dir)
    app.router.add_post("/api/analyze", post_analyze)

    return app


def _abort_if_already_serving(port: int) -> None:
    """Exactly one harness daemon per machine.

    launchd is the sole owner. `ecosystem start-all` and a manual run are both
    possible second start vectors, and two daemons on one SQLite state dir would
    double-count threats and double-fire auto-block actions.
    """
    import httpx

    try:
        r = httpx.get(f"http://127.0.0.1:{port}/api/status", timeout=2)
        if r.status_code == 200:
            logger.error(
                "A harness daemon is already serving on port %s — exiting. "
                "launchd owns this service (com.smartindustries.cyber-harness).",
                port,
            )
            raise SystemExit(0)
    except SystemExit:
        raise
    except Exception:
        pass  # Nothing healthy there: we are the owner.


# ── Daily Summary ───────────────────────────────────────────────────

async def daily_summary_loop(db: Database, pipeline: ResponsePipeline):
    """Background task: write daily threat summary JSON every 24 hours."""
    logger.info("Daily summary scheduler started")
    while True:
        try:
            threats = db.get_threats(limit=500)
            threat_dicts = [t.model_dump(mode="json") for t in threats]
            write_threat_json(threat_dicts)
        except Exception as e:
            logger.error("Daily summary error: %s", e)

        await asyncio.sleep(86400)  # 24 hours


# ── Shutdown Signals ────────────────────────────────────────────────

def _catch_stop_signals(loop: asyncio.AbstractEventLoop, on_stop: Callable[[], None]) -> bool:
    """Call ``on_stop`` on the event loop when the process is asked to stop.

    Returns False where asyncio cannot catch signals itself (Windows). Plain
    signal handlers are used there, and an idle loop may not notice one until it
    next wakes, so the caller has to wake it regularly.
    """
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, on_stop)
        return True
    except NotImplementedError:
        pass

    def _forward(signum, frame):
        if not loop.is_closed():
            loop.call_soon_threadsafe(on_stop)

    # SIGBREAK (Ctrl+Break, or the console closing) exists only on Windows.
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _forward)
    return False


async def _wait_for_stop(stop_event: asyncio.Event, loop_catches_signals: bool) -> None:
    """Wait for a stop request, waking regularly where a signal cannot wake the loop."""
    if loop_catches_signals:
        await stop_event.wait()
    else:
        while not stop_event.is_set():
            await asyncio.sleep(0.5)


async def _connect_hub(api_port: int) -> None:
    """Join the ecosystem hub; the daemon runs standalone when that fails."""
    try:
        from .ecosystem_bridge import start_daemon_hub

        await start_daemon_hub(api_port)
    except Exception as exc:
        logger.warning("Ecosystem HubRuntime not started (standalone mode): %s", exc)


# ── Main Daemon ─────────────────────────────────────────────────────

async def run_daemon():
    """Main daemon entry point."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )

    # httpx logs each address it calls, and the Slack webhook address is a secret.
    logging.getLogger("httpx").setLevel(logging.WARNING)

    # 1. Load config
    config = load_config()
    logger.info("AegisSIEM daemon starting with config from %s", CONFIG_PATH)

    # 2. Ensure Ollama
    ensure_ollama(config)

    # 3. Initialize components
    db_path = config.get("db_path", str(state_dir() / "aegissiem.db"))
    db = Database(db_path)

    engine = DetectionEngine(db)
    honeypot_manager = HoneypotManager(db)

    pipeline = ResponsePipeline(
        db=db,
        honeypot_manager=honeypot_manager,
        router_host=config.get("router_host"),
        router_user=config.get("router_user", "admin"),
        router_key=config.get("router_key"),
        slack_webhook=config.get("slack_webhook"),
        imessage_recipient=config.get("imessage_recipient"),
        geoip_lookup=resolve_geoip_lookup(config),
    )

    loop = asyncio.get_event_loop()

    # Catch stop requests before anything starts, so one that arrives during
    # startup still ends in the cleanup below.
    stop_event = asyncio.Event()

    def _signal_handler():
        logger.info("Shutdown signal received")
        stop_event.set()

    loop_catches_signals = _catch_stop_signals(loop, _signal_handler)
    stop_task = asyncio.create_task(_wait_for_stop(stop_event, loop_catches_signals))

    # 4. Start syslog input (file watcher or UDP)
    syslog_mode = config.get("syslog_mode", "file")
    observer = None

    if syslog_mode == "file":
        syslog_path = config.get("syslog_path", "/var/log/syslog")
        intake = RouterLogIntake("file", path=str(syslog_path))
        handler = SyslogFileHandler(engine, pipeline, loop, intake)
        handler.set_file(syslog_path)
        observer = Observer()
        watch_dir = os.path.realpath(Path(syslog_path).parent)
        observer.schedule(handler, watch_dir, recursive=False)
        try:
            observer.start()
            logger.info("Watching syslog file: %s", syslog_path)
        except OSError as exc:
            # For example, the folder does not exist. The rest of the daemon does not need it.
            observer = None
            intake.watching = False
            logger.warning(
                "Cannot watch the syslog file %s (%s). Router logs from AegisSIEM still arrive through the Hub.",
                syslog_path, exc,
            )
    elif syslog_mode == "udp":
        udp_port = config.get("syslog_udp_port", 514)
        intake = RouterLogIntake("udp", port=udp_port)
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: SyslogUDPProtocol(engine, pipeline, intake),
            local_addr=("0.0.0.0", udp_port),
        )
        logger.info("Listening for UDP syslog on port %d", udp_port)
    else:
        intake = RouterLogIntake("off")

    # 5-6. Start background tasks
    auto_block_task = asyncio.create_task(pipeline.auto_block_loop())

    # 7. Start daily summary
    summary_task = asyncio.create_task(daily_summary_loop(db, pipeline))

    # 8. Start HTTP API — env var > config.yml > default 8088
    # AEGISSIEM_PORT is current; ASUSGUARD_PORT kept as a legacy fallback.
    api_port = int(
        os.environ.get("AEGISSIEM_PORT")
        or os.environ.get("ASUSGUARD_PORT")
        or config.get("api_port", 8088)
    )
    api_host = resolve_api_host(config)
    _abort_if_already_serving(api_port)
    ensure_shared_secret()
    app = create_api(
        db, pipeline, engine=engine, intake=intake, allowed_hosts=tuple(config.get("allowed_hosts") or ())
    )
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, api_host, api_port).start()
    # Loopback stays available with any address: local tools use it, and so does
    # the check that only one daemon runs per machine. Look at what was bound, as
    # a host name or a short form such as 127.1 can already mean loopback.
    if not {"127.0.0.1", "0.0.0.0"} & {address[0] for address in runner.addresses}:
        await web.TCPSite(runner, "127.0.0.1", api_port).start()
    bound = [address[0] for address in runner.addresses]
    logger.info("HTTP API listening on %s port %d", " and ".join(bound), api_port)
    if not all(ipaddress.ip_address(host.split("%")[0]).is_loopback for host in bound):
        logger.warning(
            "The HTTP API is reachable from the network, and its read-only pages "
            "(threats, blocked addresses, profiles) need no sign-in. Use it on a trusted network only."
        )

    # 8b. Start ecosystem HubRuntime bridge (non-fatal standalone fallback). It can
    # take seconds, so a stop request interrupts it.
    hub_task = asyncio.create_task(_connect_hub(api_port))
    await asyncio.wait({hub_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
    if hub_task.done():
        logger.info("AegisSIEM daemon running. Press Ctrl+C to stop.")
        await stop_task
    else:
        hub_task.cancel()
        await asyncio.gather(hub_task, return_exceptions=True)

    # Cleanup
    logger.info("Shutting down...")
    try:
        from .ecosystem_bridge import stop_daemon_hub

        await stop_daemon_hub()
    except Exception:
        pass
    auto_block_task.cancel()
    summary_task.cancel()

    if observer:
        observer.stop()
        observer.join()

    await runner.cleanup()
    still_running = await honeypot_manager.stop_all()
    if still_running:
        logger.error("%d honeypot listener(s) could not be stopped during shutdown", still_running)
    db.close()
    logger.info("AegisSIEM daemon stopped.")


def main():
    """CLI entry point."""
    asyncio.run(run_daemon())


if __name__ == "__main__":
    main()
