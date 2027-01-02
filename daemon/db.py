"""AegisSIEM Daemon - SQLite database for threats, profiles, honeypot events, and approvals."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Sequence

from .models import (
    AUTO_BLOCK_DELAY,
    Approval,
    AttackerProfile,
    BlockedIP,
    EscalationLevel,
    HoneypotEvent,
    LogEvent,
    Severity,
    ThreatEvent,
    ThreatStatus,
    utc_now,
)
from .paths import state_dir

DEFAULT_DB_PATH = state_dir() / "aegissiem.db"
LOG_RING_SIZE = 10_000


class Database:
    """SQLite-backed storage for AegisSIEM daemon state."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # It holds passwords typed into honeypots: for this user only. SQLite gives
        # the files it creates beside the database the same permissions.
        self.db_path.touch(mode=0o600)
        for path in (self.db_path, *self.db_path.parent.glob(f"{self.db_path.name}-*")):
            path.chmod(0o600)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self._init_tables()
        self._upgrade()

    def _upgrade(self) -> None:
        """Adjust, once, what older versions stored.

        They counted the time to an automatic block from the router's local time but
        compared it with UTC, so an address could be blocked hours too early. Alerts
        that are still open get the full delay from now.
        """
        columns = {row["name"] for row in self.conn.execute("PRAGMA table_info(approvals)")}
        if "threat_id" not in columns:
            with self.conn:
                self.conn.execute("ALTER TABLE approvals ADD COLUMN threat_id INTEGER")
        if self._schema_version() >= 1:
            return
        with self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            if self._schema_version() < 1:
                self.conn.execute(
                    "UPDATE threats SET auto_block_at = ? WHERE status = 'open' AND auto_block_at IS NOT NULL",
                    ((utc_now() + AUTO_BLOCK_DELAY).isoformat(),),
                )
                self.conn.execute("PRAGMA user_version = 1")

    def _schema_version(self) -> int:
        return self.conn.execute("PRAGMA user_version").fetchone()[0]

    def _init_tables(self):
        cur = self.conn.cursor()
        cur.executescript("""
            CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                router_name TEXT DEFAULT '',
                threat_type TEXT DEFAULT '',
                source_ip TEXT,
                severity TEXT DEFAULT 'LOW',
                raw_log TEXT DEFAULT '',
                status TEXT DEFAULT 'open',
                auto_block_at TEXT
            );

            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                router_name TEXT DEFAULT '',
                blocked_at TEXT NOT NULL,
                blocked_by TEXT DEFAULT 'auto',
                unblocked_at TEXT
            );

            CREATE TABLE IF NOT EXISTS log_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                message TEXT NOT NULL,
                event_type TEXT DEFAULT 'OTHER',
                source_ip TEXT,
                mac_address TEXT,
                raw_line TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS attacker_profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL UNIQUE,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                total_attempts INTEGER DEFAULT 0,
                escalation_level INTEGER DEFAULT 0,
                asn TEXT,
                asn_org TEXT,
                country TEXT,
                city TEXT,
                reverse_dns TEXT,
                whois_org TEXT,
                whois_netblock TEXT,
                subnet_24 TEXT,
                related_profile_ids TEXT DEFAULT '[]',
                credentials_tried TEXT DEFAULT '[]',
                tools_detected TEXT DEFAULT '[]',
                metadata TEXT DEFAULT '{}',
                llm_summary TEXT,
                llm_updated_at TEXT
            );

            CREATE TABLE IF NOT EXISTS honeypot_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                attacker_ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                service TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload TEXT,
                profile_id INTEGER
            );

            CREATE TABLE IF NOT EXISTS approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                summary TEXT,
                created_at TEXT NOT NULL,
                resolved_at TEXT
            );

            CREATE TABLE IF NOT EXISTS triage_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                threat_id INTEGER,
                source_ip TEXT,
                severity TEXT DEFAULT 'MEDIUM',
                verdict TEXT DEFAULT 'unknown',
                disruptive_critical INTEGER DEFAULT 0,
                summary TEXT DEFAULT '',
                redacted_event TEXT DEFAULT '',
                mitre_techniques TEXT DEFAULT '[]',
                proposals TEXT DEFAULT '[]',
                triage_timeline TEXT DEFAULT '[]',
                redaction_summary TEXT DEFAULT '{}',
                model TEXT DEFAULT '',
                provider TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_threats_status ON threats(status);
            CREATE INDEX IF NOT EXISTS idx_threats_source_ip ON threats(source_ip);
            CREATE INDEX IF NOT EXISTS idx_blocked_ip ON blocked_ips(ip);
            CREATE INDEX IF NOT EXISTS idx_profiles_ip ON attacker_profiles(ip);
            CREATE INDEX IF NOT EXISTS idx_triage_runs_threat_id ON triage_runs(threat_id);
            CREATE INDEX IF NOT EXISTS idx_profiles_subnet ON attacker_profiles(subnet_24);
            CREATE INDEX IF NOT EXISTS idx_honeypot_ip ON honeypot_events(attacker_ip);
            CREATE INDEX IF NOT EXISTS idx_honeypot_timestamp ON honeypot_events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
        """)
        self.conn.commit()

    # ── Log Events ──────────────────────────────────────────────────

    def insert_log_event(self, event: LogEvent) -> int:
        # Undone as a whole if it fails, so that trying again does not store it twice.
        with self.conn:
            cur = self.conn.execute(
                """INSERT INTO log_events (timestamp, source, message, event_type, source_ip, mac_address, raw_line)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    event.timestamp.isoformat(),
                    event.source,
                    event.message,
                    event.event_type.value,
                    event.source_ip,
                    event.mac_address,
                    event.raw_line,
                ),
            )
            self._trim_log_ring()
        return cur.lastrowid  # type: ignore[return-value]

    def _trim_log_ring(self):
        """Remove the oldest lines above the limit. The caller commits."""
        count = self.conn.execute("SELECT COUNT(*) FROM log_events").fetchone()[0]
        if count > LOG_RING_SIZE:
            excess = count - LOG_RING_SIZE
            self.conn.execute(
                "DELETE FROM log_events WHERE id IN (SELECT id FROM log_events ORDER BY id ASC LIMIT ?)",
                (excess,),
            )

    def get_recent_log_events(self, limit: int = 100) -> list[LogEvent]:
        rows = self.conn.execute(
            "SELECT * FROM log_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [self._row_to_log_event(r) for r in rows]

    def _row_to_log_event(self, row: sqlite3.Row) -> LogEvent:
        return LogEvent(
            timestamp=datetime.fromisoformat(row["timestamp"]),
            source=row["source"],
            message=row["message"],
            event_type=row["event_type"],
            source_ip=row["source_ip"],
            mac_address=row["mac_address"],
            raw_line=row["raw_line"],
        )

    # ── Threats ─────────────────────────────────────────────────────

    def insert_threat(self, threat: ThreatEvent) -> int:
        cur = self.conn.execute(
            """INSERT INTO threats (timestamp, router_name, threat_type, source_ip, severity, raw_log, status, auto_block_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                threat.timestamp.isoformat(),
                threat.router_name,
                threat.threat_type,
                threat.source_ip,
                threat.severity.value,
                threat.raw_log,
                threat.status.value,
                threat.auto_block_at.isoformat() if threat.auto_block_at else None,
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_threat(self, threat_id: int) -> Optional[ThreatEvent]:
        row = self.conn.execute("SELECT * FROM threats WHERE id = ?", (threat_id,)).fetchone()
        return self._row_to_threat(row) if row else None

    def get_threats(
        self, status: Optional[str] = None, limit: int = 100, severities: Sequence[str] = ()
    ) -> list[ThreatEvent]:
        """The newest threats, optionally only those with a status or one of some severities."""
        conditions, values = [], []
        if status:
            conditions.append("status = ?")
            values.append(status)
        if severities:
            conditions.append(f"severity IN ({', '.join('?' * len(severities))})")
            values.extend(severities)
        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        rows = self.conn.execute(
            f"SELECT * FROM threats {where} ORDER BY id DESC LIMIT ?", (*values, limit)
        ).fetchall()
        return [self._row_to_threat(r) for r in rows]

    def get_threats_aggregated(self) -> dict:
        """Return threat counts grouped by status and severity."""
        by_status = {}
        for row in self.conn.execute("SELECT status, COUNT(*) as cnt FROM threats GROUP BY status").fetchall():
            by_status[row["status"]] = row["cnt"]
        by_severity = {}
        for row in self.conn.execute("SELECT severity, COUNT(*) as cnt FROM threats GROUP BY severity").fetchall():
            by_severity[row["severity"]] = row["cnt"]
        return {"by_status": by_status, "by_severity": by_severity}

    def get_open_threats_past_deadline(self) -> list[ThreatEvent]:
        now = datetime.utcnow().isoformat()
        rows = self.conn.execute(
            "SELECT * FROM threats WHERE status = 'open' AND auto_block_at IS NOT NULL AND auto_block_at <= ?",
            (now,),
        ).fetchall()
        return [self._row_to_threat(r) for r in rows]

    def update_threat_status(self, threat_id: int, status: ThreatStatus):
        self.conn.execute(
            "UPDATE threats SET status = ? WHERE id = ?",
            (status.value, threat_id),
        )
        self.conn.commit()

    def correct_threat(self, threat_id: int, threat: ThreatEvent) -> bool:
        """Replace the details of a stored threat with those of ``threat``.

        Does nothing and returns False if the stored threat no longer protects
        against this attack: it was dealt with, its address is not blocked any more,
        or its automatic block was called off because of an event at another time.
        """
        deadline = threat.auto_block_at.isoformat() if threat.auto_block_at else None
        with self.conn:
            cur = self.conn.execute(
                """UPDATE threats SET timestamp = :time, router_name = :router, raw_log = :log,
                       auto_block_at = CASE WHEN auto_block_at IS NULL THEN NULL ELSE :deadline END
                   WHERE id = :id
                       AND (auto_block_at IS NOT NULL OR :deadline IS NULL OR timestamp = :time)
                       AND (status = 'open' OR (status = 'blocked' AND EXISTS (
                           SELECT 1 FROM blocked_ips
                           WHERE blocked_ips.ip = threats.source_ip AND unblocked_at IS NULL)))""",
                {
                    "time": threat.timestamp.isoformat(),
                    "router": threat.router_name,
                    "log": threat.raw_log,
                    "deadline": deadline,
                    "id": threat_id,
                },
            )
        return cur.rowcount > 0

    def clear_auto_block_deadline(self, threat_id: int) -> None:
        """Remove a threat's auto-block deadline.

        Called when an operator denies (or the TTL expires on) a provisional
        block: the threat goes back to ``open``, and without this its past
        deadline would make ``get_open_threats_past_deadline`` hand it straight
        back to the auto-block loop, overriding the decision.
        """
        self.conn.execute(
            "UPDATE threats SET auto_block_at = NULL WHERE id = ?",
            (threat_id,),
        )
        self.conn.commit()

    def _row_to_threat(self, row: sqlite3.Row) -> ThreatEvent:
        return ThreatEvent(
            id=row["id"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            router_name=row["router_name"],
            threat_type=row["threat_type"],
            source_ip=row["source_ip"],
            severity=Severity(row["severity"]),
            raw_log=row["raw_log"],
            status=ThreatStatus(row["status"]),
            auto_block_at=datetime.fromisoformat(row["auto_block_at"]) if row["auto_block_at"] else None,
        )

    # ── Blocked IPs ─────────────────────────────────────────────────

    def insert_blocked_ip(self, blocked: BlockedIP) -> int:
        cur = self.conn.execute(
            """INSERT INTO blocked_ips (ip, router_name, blocked_at, blocked_by, unblocked_at)
               VALUES (?, ?, ?, ?, ?)""",
            (
                blocked.ip,
                blocked.router_name,
                blocked.blocked_at.isoformat(),
                blocked.blocked_by,
                blocked.unblocked_at.isoformat() if blocked.unblocked_at else None,
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_blocked_ips(self, active_only: bool = True) -> list[BlockedIP]:
        if active_only:
            rows = self.conn.execute(
                "SELECT * FROM blocked_ips WHERE unblocked_at IS NULL ORDER BY id DESC"
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM blocked_ips ORDER BY id DESC").fetchall()
        return [self._row_to_blocked(r) for r in rows]

    def unblock_ip(self, ip: str):
        self.conn.execute(
            "UPDATE blocked_ips SET unblocked_at = ? WHERE ip = ? AND unblocked_at IS NULL",
            (datetime.utcnow().isoformat(), ip),
        )
        self.conn.commit()

    def approve_block(self, ip: str, router_name: str) -> bool:
        """Mark the active block of ``ip`` on this router as approved. False when there is none."""
        cur = self.conn.execute(
            "UPDATE blocked_ips SET blocked_by = 'approval' WHERE ip = ? AND router_name = ? AND unblocked_at IS NULL",
            (ip, router_name),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def move_block(self, ip: str, router_name: str) -> None:
        """Record that the active block of ``ip`` is now on this router. Who approved it stays as it is."""
        self.conn.execute(
            "UPDATE blocked_ips SET router_name = ? WHERE ip = ? AND unblocked_at IS NULL", (router_name, ip)
        )
        self.conn.commit()

    def _row_to_blocked(self, row: sqlite3.Row) -> BlockedIP:
        return BlockedIP(
            id=row["id"],
            ip=row["ip"],
            router_name=row["router_name"],
            blocked_at=datetime.fromisoformat(row["blocked_at"]),
            blocked_by=row["blocked_by"],
            unblocked_at=datetime.fromisoformat(row["unblocked_at"]) if row["unblocked_at"] else None,
        )

    # ── Attacker Profiles ───────────────────────────────────────────

    def upsert_profile(self, profile: AttackerProfile) -> int:
        existing = self.get_profile_by_ip(profile.ip)
        if existing:
            self.conn.execute(
                """UPDATE attacker_profiles SET
                    last_seen = ?, total_attempts = ?, escalation_level = ?,
                    asn = COALESCE(?, asn), asn_org = COALESCE(?, asn_org),
                    country = COALESCE(?, country), city = COALESCE(?, city),
                    reverse_dns = COALESCE(?, reverse_dns),
                    whois_org = COALESCE(?, whois_org), whois_netblock = COALESCE(?, whois_netblock),
                    subnet_24 = ?, related_profile_ids = ?,
                    credentials_tried = ?, tools_detected = ?,
                    metadata = ?, llm_summary = COALESCE(?, llm_summary),
                    llm_updated_at = COALESCE(?, llm_updated_at)
                WHERE ip = ?""",
                (
                    profile.last_seen.isoformat(),
                    profile.total_attempts,
                    profile.escalation_level.value,
                    profile.asn,
                    profile.asn_org,
                    profile.country,
                    profile.city,
                    profile.reverse_dns,
                    profile.whois_org,
                    profile.whois_netblock,
                    profile.subnet_24,
                    json.dumps(profile.related_profile_ids),
                    json.dumps(profile.credentials_tried),
                    json.dumps(profile.tools_detected),
                    json.dumps(profile.metadata),
                    profile.llm_summary,
                    profile.llm_updated_at.isoformat() if profile.llm_updated_at else None,
                    profile.ip,
                ),
            )
            self.conn.commit()
            return existing.id  # type: ignore[return-value]
        else:
            cur = self.conn.execute(
                """INSERT INTO attacker_profiles
                   (ip, first_seen, last_seen, total_attempts, escalation_level,
                    asn, asn_org, country, city, reverse_dns, whois_org, whois_netblock,
                    subnet_24, related_profile_ids, credentials_tried, tools_detected,
                    metadata, llm_summary, llm_updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    profile.ip,
                    profile.first_seen.isoformat(),
                    profile.last_seen.isoformat(),
                    profile.total_attempts,
                    profile.escalation_level.value,
                    profile.asn,
                    profile.asn_org,
                    profile.country,
                    profile.city,
                    profile.reverse_dns,
                    profile.whois_org,
                    profile.whois_netblock,
                    profile.subnet_24,
                    json.dumps(profile.related_profile_ids),
                    json.dumps(profile.credentials_tried),
                    json.dumps(profile.tools_detected),
                    json.dumps(profile.metadata),
                    profile.llm_summary,
                    profile.llm_updated_at.isoformat() if profile.llm_updated_at else None,
                ),
            )
            self.conn.commit()
            return cur.lastrowid  # type: ignore[return-value]

    def get_profile_by_ip(self, ip: str) -> Optional[AttackerProfile]:
        row = self.conn.execute("SELECT * FROM attacker_profiles WHERE ip = ?", (ip,)).fetchone()
        return self._row_to_profile(row) if row else None

    def get_profiles(self, limit: int = 100) -> list[AttackerProfile]:
        rows = self.conn.execute(
            "SELECT * FROM attacker_profiles ORDER BY last_seen DESC LIMIT ?", (limit,)
        ).fetchall()
        return [self._row_to_profile(r) for r in rows]

    def get_profiles_by_subnet(self, subnet_24: str) -> list[AttackerProfile]:
        rows = self.conn.execute(
            "SELECT * FROM attacker_profiles WHERE subnet_24 = ?", (subnet_24,)
        ).fetchall()
        return [self._row_to_profile(r) for r in rows]

    def count_profiles(self) -> int:
        """Total attacker profiles (not capped by a page limit)."""
        return int(self.conn.execute("SELECT COUNT(*) FROM attacker_profiles").fetchone()[0])

    def count_active_profiles(self) -> int:
        """Profiles that have escalated past OBSERVE (escalation_level >= 1), i.e.
        'active' attackers — matching how the MCP status tool counts them."""
        return int(
            self.conn.execute(
                "SELECT COUNT(*) FROM attacker_profiles WHERE escalation_level >= 1"
            ).fetchone()[0]
        )

    def count_honeypot_events(self, hours: int = 24) -> int:
        """Honeypot events within the last `hours` (default 24), no page limit.

        Timestamps are stored as naive UTC (datetime.utcnow().isoformat()), so the
        cutoff is computed the same way to keep the string comparison valid."""
        now = datetime.utcnow()
        since = (now - timedelta(hours=hours)).isoformat()
        # Upper-bound at 'now' so events with a future timestamp (e.g. after a
        # backward clock correction) are not counted in the 24h window.
        upper = now.isoformat()
        return int(
            self.conn.execute(
                "SELECT COUNT(*) FROM honeypot_events WHERE timestamp >= ? AND timestamp <= ?",
                (since, upper),
            ).fetchone()[0]
        )

    def _row_to_profile(self, row: sqlite3.Row) -> AttackerProfile:
        return AttackerProfile(
            id=row["id"],
            ip=row["ip"],
            first_seen=datetime.fromisoformat(row["first_seen"]),
            last_seen=datetime.fromisoformat(row["last_seen"]),
            total_attempts=row["total_attempts"],
            escalation_level=EscalationLevel(row["escalation_level"]),
            asn=row["asn"],
            asn_org=row["asn_org"],
            country=row["country"],
            city=row["city"],
            reverse_dns=row["reverse_dns"],
            whois_org=row["whois_org"],
            whois_netblock=row["whois_netblock"],
            subnet_24=row["subnet_24"],
            related_profile_ids=json.loads(row["related_profile_ids"] or "[]"),
            credentials_tried=json.loads(row["credentials_tried"] or "[]"),
            tools_detected=json.loads(row["tools_detected"] or "[]"),
            metadata=json.loads(row["metadata"] or "{}"),
            llm_summary=row["llm_summary"],
            llm_updated_at=datetime.fromisoformat(row["llm_updated_at"]) if row["llm_updated_at"] else None,
        )

    # ── Honeypot Events ─────────────────────────────────────────────

    def insert_honeypot_event(self, event: HoneypotEvent) -> int:
        cur = self.conn.execute(
            """INSERT INTO honeypot_events (timestamp, attacker_ip, port, service, event_type, payload, profile_id)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                event.timestamp.isoformat(),
                event.attacker_ip,
                event.port,
                event.service,
                event.event_type,
                event.payload,
                event.profile_id,
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_honeypot_events(self, limit: int = 100) -> list[HoneypotEvent]:
        rows = self.conn.execute(
            "SELECT * FROM honeypot_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [self._row_to_honeypot(r) for r in rows]

    def _row_to_honeypot(self, row: sqlite3.Row) -> HoneypotEvent:
        return HoneypotEvent(
            id=row["id"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            attacker_ip=row["attacker_ip"],
            port=row["port"],
            service=row["service"],
            event_type=row["event_type"],
            payload=row["payload"],
            profile_id=row["profile_id"],
        )

    # ── Approvals ───────────────────────────────────────────────────

    def insert_approval(self, approval: Approval) -> int:
        cur = self.conn.execute(
            """INSERT INTO approvals (profile_id, action, status, summary, created_at, resolved_at, threat_id)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                approval.profile_id,
                approval.action,
                approval.status,
                approval.summary,
                approval.created_at.isoformat(),
                approval.resolved_at.isoformat() if approval.resolved_at else None,
                approval.threat_id,
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_approval(self, approval_id: int) -> Optional[Approval]:
        row = self.conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return self._row_to_approval(row) if row else None

    def get_pending_approvals(self) -> list[Approval]:
        rows = self.conn.execute(
            "SELECT * FROM approvals WHERE status = 'pending' ORDER BY id DESC"
        ).fetchall()
        return [self._row_to_approval(r) for r in rows]

    def update_approval(self, approval_id: int, status: str):
        self.conn.execute(
            "UPDATE approvals SET status = ?, resolved_at = ? WHERE id = ?",
            (status, datetime.utcnow().isoformat(), approval_id),
        )
        self.conn.commit()

    def _row_to_approval(self, row: sqlite3.Row) -> Approval:
        return Approval(
            id=row["id"],
            profile_id=row["profile_id"],
            action=row["action"],
            status=row["status"],
            summary=row["summary"],
            created_at=datetime.fromisoformat(row["created_at"]),
            resolved_at=datetime.fromisoformat(row["resolved_at"]) if row["resolved_at"] else None,
            threat_id=row["threat_id"],
        )

    # ── WP5 Triage Runs & Forensic Profiles ─────────────────────────

    def insert_triage_run(self, run: dict) -> int:
        from datetime import timezone
        created_at = run.get("created_at") or datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            """INSERT INTO triage_runs (
                threat_id, source_ip, severity, verdict, disruptive_critical,
                summary, redacted_event, mitre_techniques, proposals,
                triage_timeline, redaction_summary, model, provider, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                run.get("threat_id"),
                run.get("source_ip"),
                str(run.get("severity") or "MEDIUM"),
                str(run.get("verdict") or "unknown"),
                1 if run.get("disruptive_critical") else 0,
                str(run.get("summary") or ""),
                str(run.get("redacted_event") or ""),
                json.dumps(run.get("mitre_techniques") or []),
                json.dumps(run.get("proposals") or []),
                json.dumps(run.get("triage_timeline") or []),
                json.dumps(run.get("redaction_summary") or {}),
                str(run.get("model") or ""),
                str(run.get("provider") or ""),
                created_at,
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_triage_run(self, run_id: int) -> Optional[dict]:
        row = self.conn.execute("SELECT * FROM triage_runs WHERE id = ?", (run_id,)).fetchone()
        return self._row_to_triage_run(row) if row else None

    def list_triage_runs(self, *, threat_id: Optional[int] = None, limit: int = 50) -> list[dict]:
        if threat_id is not None:
            rows = self.conn.execute(
                "SELECT * FROM triage_runs WHERE threat_id = ? ORDER BY id DESC LIMIT ?",
                (threat_id, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM triage_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_triage_run(r) for r in rows]

    def _row_to_triage_run(self, row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "run_id": row["id"],
            "threat_id": row["threat_id"],
            "source_ip": row["source_ip"],
            "severity": row["severity"],
            "verdict": row["verdict"],
            "disruptive_critical": bool(row["disruptive_critical"]),
            "summary": row["summary"],
            "redacted_event": row["redacted_event"],
            "mitre_techniques": json.loads(row["mitre_techniques"] or "[]"),
            "proposals": json.loads(row["proposals"] or "[]"),
            "triage_timeline": json.loads(row["triage_timeline"] or "[]"),
            "redaction_summary": json.loads(row["redaction_summary"] or "{}"),
            "model": row["model"],
            "provider": row["provider"],
            "created_at": row["created_at"],
        }

    def close(self):
        self.conn.close()
