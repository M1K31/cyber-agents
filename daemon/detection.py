"""AegisSIEM Daemon - Consolidated detection engine for brute force, deauth, and DNS rebind attacks."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Optional

from .db import Database
from .models import (
    AUTO_BLOCK_DELAY,
    AttackerProfile,
    EscalationLevel,
    EventType,
    LogEvent,
    Severity,
    ThreatEvent,
)
from .syslog_parser import dns_rebind_name

logger = logging.getLogger(__name__)

REALERT_AFTER = timedelta(hours=24)


# ── Escalation Logic ────────────────────────────────────────────────

def compute_escalation(total_attempts: int, current_level: EscalationLevel) -> EscalationLevel:
    """Compute the escalation level based on attempt count. Never de-escalates.

    PROFILED is the highest level reached by counting. INVESTIGATE needs an
    operator's approval (see ResponsePipeline.carry_out).
    """
    if total_attempts >= 20:
        target = EscalationLevel.PROFILED
    elif total_attempts >= 10:
        target = EscalationLevel.CONTAIN
    elif total_attempts >= 5:
        target = EscalationLevel.ALERT
    else:
        target = EscalationLevel.OBSERVE

    # Never de-escalate
    if target.rank > current_level.rank:
        return target
    return current_level


def escalate_profile(db: Database, ip: str, total_attempts: int) -> Optional[AttackerProfile]:
    """Update a profile's escalation level based on cumulative attempts."""
    profile = db.get_profile_by_ip(ip)
    if not profile:
        return None

    new_level = compute_escalation(total_attempts, profile.escalation_level)
    if new_level != profile.escalation_level:
        profile.escalation_level = new_level
        profile.total_attempts = total_attempts
        profile.last_seen = datetime.utcnow()
        db.upsert_profile(profile)
        logger.info("Escalated %s to %s (attempts=%d)", ip, new_level.name, total_attempts)

    return profile


def check_escalation(db: Database, ip: str) -> Optional[EscalationLevel]:
    """Check and propagate escalation to /24 subnet peers."""
    profile = db.get_profile_by_ip(ip)
    if not profile or not profile.subnet_24:
        return profile.escalation_level if profile else None

    peers = db.get_profiles_by_subnet(profile.subnet_24)
    for peer in peers:
        if peer.ip == ip:
            continue
        peer_level = compute_escalation(peer.total_attempts, peer.escalation_level)
        # Propagate: if main profile is at CONTAIN or above, raise peers to at least ALERT
        if profile.escalation_level.rank >= EscalationLevel.CONTAIN.rank:
            if peer_level.rank < EscalationLevel.ALERT.rank:
                peer.escalation_level = EscalationLevel.ALERT
                db.upsert_profile(peer)
                logger.info("Propagated ALERT to subnet peer %s", peer.ip)

    return profile.escalation_level


# ── Brute Force Detector ───────────────────────────────────────────

# Fewer failures before a sign-in are somebody mistyping their password
MIN_FAILURES_BEFORE_SUCCESS = 3


class BruteForceDetector:
    """Detects brute force login attempts using sliding windows."""

    def __init__(
        self,
        max_failures: int = 5,
        window: int = 3600,
        slow_threshold: int = 10,
        auto_block_delay: timedelta = AUTO_BLOCK_DELAY,
    ):
        self.max_failures = max_failures
        self.window = window  # seconds
        self.slow_threshold = slow_threshold
        self.auto_block_delay = auto_block_delay
        self._failures: dict[str, list[datetime]] = {}
        self._total_failures: dict[str, int] = {}
        self._since_success: dict[str, int] = {}
        self._alerted: dict[str, datetime] = {}

    def _should_alert(self, key: str, now: datetime) -> bool:
        """One alert per address and kind in REALERT_AFTER, so a returning attacker is reported again."""
        last = self._alerted.get(key)
        if last is not None and now - last < REALERT_AFTER:
            return False
        self._alerted[key] = now
        return True

    def _prune(self, ip: str, now: datetime):
        cutoff = now - timedelta(seconds=self.window)
        self._failures[ip] = [t for t in self._failures.get(ip, []) if t > cutoff]

    def _threat(self, event: LogEvent, threat_type: str, severity: Severity, delay: timedelta) -> ThreatEvent:
        """A threat whose address is blocked ``delay`` after the line arrived, unless it is a home device."""
        threat = ThreatEvent(
            timestamp=event.timestamp,
            router_name=event.router or event.source,
            threat_type=threat_type,
            source_ip=event.source_ip,
            severity=severity,
            raw_log=event.raw_line,
        )
        if not threat.home_device:
            threat.auto_block_at = event.received_at + delay
        return threat

    def process(self, event: LogEvent) -> Optional[ThreatEvent]:
        ip = event.source_ip
        if not ip:
            return None

        now = event.received_at

        if event.event_type == EventType.LOGIN_SUCCESS:
            # Several failures, then a success = brute force success. After fewer, the
            # other counts stay: a success must not hide the guessing around it.
            if self._since_success.pop(ip, 0) >= MIN_FAILURES_BEFORE_SUCCESS:
                self._failures.pop(ip, None)
                self._total_failures.pop(ip, None)
                self._alerted.pop(ip, None)
                return self._threat(event, "brute_force_success", Severity.CRITICAL, timedelta(0))
            return None

        if event.event_type not in (EventType.LOGIN_FAIL, EventType.CAPTCHA_ERROR):
            return None

        # Track failure
        self._failures.setdefault(ip, []).append(now)
        self._total_failures[ip] = self._total_failures.get(ip, 0) + 1
        self._since_success[ip] = self._since_success.get(ip, 0) + 1
        self._prune(ip, now)

        burst_count = len(self._failures[ip])
        total = self._total_failures[ip]

        # Burst detection: N failures within window
        if burst_count >= self.max_failures and self._should_alert(ip, now):
            return self._threat(event, "brute_force_burst", Severity.HIGH, self.auto_block_delay)

        # Slow brute force detection
        if total >= self.slow_threshold and self._should_alert(f"{ip}_slow", now):
            return self._threat(event, "brute_force_slow", Severity.HIGH, self.auto_block_delay)

        return None


# ── Deauth Detector ────────────────────────────────────────────────

class DeauthDetector:
    """Detects excessive deauthentication frames (potential deauth attack)."""

    BAND_STEERING_REASONS = {"band steering", "band_steering"}

    def __init__(self, rate_threshold: int = 20, window: int = 60):
        self.rate_threshold = rate_threshold
        self.window = window  # seconds
        self._events: dict[str, list[datetime]] = {}

    def _prune(self, mac: str, now: datetime):
        cutoff = now - timedelta(seconds=self.window)
        self._events[mac] = [t for t in self._events.get(mac, []) if t > cutoff]

    def process(self, event: LogEvent) -> Optional[ThreatEvent]:
        if event.event_type != EventType.DEAUTH:
            return None

        mac = event.mac_address
        if not mac:
            return None

        # Filter band steering
        msg_lower = event.message.lower()
        for reason in self.BAND_STEERING_REASONS:
            if reason in msg_lower:
                return None

        now = event.received_at
        self._events.setdefault(mac, []).append(now)
        self._prune(mac, now)

        if len(self._events[mac]) >= self.rate_threshold:
            self._events[mac] = []  # Reset after alert
            return ThreatEvent(
                timestamp=event.timestamp,
                router_name=event.router or event.source,
                threat_type="deauth_flood",
                source_ip=None,
                severity=Severity.HIGH,
                raw_log=event.raw_line,
            )

        return None


# ── DNS Rebind Detector ────────────────────────────────────────────

class DNSRebindDetector:
    """Detects DNS rebinding attempts, filtering known benign sources."""

    WHITELIST = {"chromecast", "google", "localhost"}
    REPEAT_AFTER = timedelta(days=1)
    MAX_SEEN = 1000

    def __init__(self):
        self._seen: dict[str, datetime] = {}  # name -> when it was reported, oldest first

    def process(self, event: LogEvent) -> Optional[ThreatEvent]:
        if event.event_type != EventType.DNS_REBIND:
            return None

        msg_lower = event.message.lower()
        for safe in self.WHITELIST:
            if safe in msg_lower:
                return None

        # The router repeats the line at every lookup: report each name once a day
        name = dns_rebind_name(event.message)
        reported = self._seen.get(name)
        if reported is not None and abs(event.received_at - reported) < self.REPEAT_AFTER:
            return None
        self._seen.pop(name, None)
        if len(self._seen) >= self.MAX_SEEN:
            self._seen.pop(next(iter(self._seen)))
        self._seen[name] = event.received_at

        return ThreatEvent(
            timestamp=event.timestamp,
            router_name=event.router or event.source,
            threat_type="dns_rebind",
            source_ip=event.source_ip,
            severity=Severity.MEDIUM,
            raw_log=event.raw_line,
        )


# ── Detection Engine ───────────────────────────────────────────────

class DetectionEngine:
    """Dispatches log events to all detectors and manages attacker profiles."""

    def __init__(self, db: Database):
        self.db = db
        self._detectors: dict[str, tuple] = {}

    def process_event(self, event: LogEvent, source: str = "", *, is_new: bool = True) -> list[ThreatEvent]:
        """Process a log event through all detectors.

        Each ``source`` of log lines has detectors of its own. Lines sent over UDP can
        be forged, and must not change what is detected in lines from elsewhere.
        ``is_new`` is False for another source's copy of a line that already counted
        towards the attacker's profile.

        Returns list of generated threat events.
        """
        threats: list[ThreatEvent] = []

        if source not in self._detectors:
            self._detectors[source] = (BruteForceDetector(), DeauthDetector(), DNSRebindDetector())
        for detector in self._detectors[source]:
            threat = detector.process(event)
            if threat:
                threats.append(threat)

        # Update attacker profile for events with source IPs
        if is_new and event.source_ip and event.event_type in (
            EventType.LOGIN_FAIL,
            EventType.CAPTCHA_ERROR,
            EventType.LOGIN_SUCCESS,
        ):
            try:
                self._update_profile(event)
            except Exception:
                # Still report the threat. The event may hold private data, so it is not logged.
                logger.exception("Could not update an attacker profile")

        return threats

    def _update_profile(self, event: LogEvent):
        """Create or update an attacker profile for the given event."""
        ip = event.source_ip
        if not ip:
            return

        profile = self.db.get_profile_by_ip(ip)
        now = event.received_at

        if profile is None:
            # Compute /24 subnet
            parts = ip.rsplit(".", 1)
            subnet_24 = f"{parts[0]}.0/24" if len(parts) == 2 else None

            profile = AttackerProfile(
                ip=ip,
                first_seen=now,
                last_seen=now,
                total_attempts=1,
                subnet_24=subnet_24,
            )
        else:
            profile.last_seen = now
            profile.total_attempts += 1

        self.db.upsert_profile(profile)

        # Check escalation
        escalate_profile(self.db, ip, profile.total_attempts)
        check_escalation(self.db, ip)
