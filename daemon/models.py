"""AegisSIEM Daemon - Data models for log events, threats, profiles, and honeypot."""

from __future__ import annotations

import enum
from datetime import datetime, timedelta, timezone
from typing import Optional

from pydantic import BaseModel, Field, computed_field

from .addresses import is_home_address


def utc_now() -> datetime:
    """The current time as the database stores it: UTC, without a zone."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class EventType(str, enum.Enum):
    LOGIN_FAIL = "LOGIN_FAIL"
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    CAPTCHA_ERROR = "CAPTCHA_ERROR"
    DEAUTH = "DEAUTH"
    DNS_REBIND = "DNS_REBIND"
    OTHER = "OTHER"


class Severity(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatStatus(str, enum.Enum):
    open = "open"
    acknowledged = "acknowledged"
    blocked = "blocked"
    resolved = "resolved"


class LogEvent(BaseModel):
    timestamp: datetime
    source: str
    message: str
    event_type: EventType = EventType.OTHER
    source_ip: Optional[str] = None
    mac_address: Optional[str] = None
    raw_line: str = ""
    router: str = ""  # name of the router the line came from, when known
    # In UTC. ``timestamp`` is the time in the line: the router's local time, which can
    # be wrong or forged. Use it only to show it and to recognise copies of a line.
    received_at: datetime = Field(default_factory=utc_now)


# Raised by failed sign-ins to the router
SIGN_IN_THREATS = {"brute_force_burst", "brute_force_slow", "brute_force_success"}
# From an alert for repeated failed sign-ins to the automatic block
AUTO_BLOCK_DELAY = timedelta(hours=3)
HOME_DEVICE_NOTE = "Home devices are not blocked automatically"


class ThreatEvent(BaseModel):
    id: Optional[int] = None
    timestamp: datetime  # the time in the log line
    router_name: str = ""
    threat_type: str = ""
    source_ip: Optional[str] = None
    severity: Severity = Severity.LOW
    raw_log: str = ""
    status: ThreatStatus = ThreatStatus.open
    auto_block_at: Optional[datetime] = None  # in UTC

    @computed_field  # type: ignore[prop-decorator]
    @property
    def home_device(self) -> bool:
        """A device at home had trouble signing in to the router: alert, but never block by itself."""
        return self.threat_type in SIGN_IN_THREATS and is_home_address(self.source_ip)


class BlockedIP(BaseModel):
    id: Optional[int] = None
    ip: str
    router_name: str = ""
    blocked_at: datetime = Field(default_factory=datetime.utcnow)
    blocked_by: str = "auto"
    unblocked_at: Optional[datetime] = None


class EscalationLevel(int, enum.Enum):
    OBSERVE = 0
    ALERT = 1
    CONTAIN = 2
    PROFILED = 25  # stored value; it sits between CONTAIN and INVESTIGATE
    INVESTIGATE = 3

    @property
    def rank(self) -> float:
        """Position in the escalation order. Compare this, not the stored value."""
        return 2.5 if self is EscalationLevel.PROFILED else float(self.value)


class AttackerProfile(BaseModel):
    id: Optional[int] = None
    ip: str
    first_seen: datetime = Field(default_factory=datetime.utcnow)
    last_seen: datetime = Field(default_factory=datetime.utcnow)
    total_attempts: int = 0
    escalation_level: EscalationLevel = EscalationLevel.OBSERVE
    asn: Optional[str] = None
    asn_org: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    reverse_dns: Optional[str] = None
    whois_org: Optional[str] = None
    whois_netblock: Optional[str] = None
    subnet_24: Optional[str] = None
    related_profile_ids: list[int] = Field(default_factory=list)
    credentials_tried: list[str] = Field(default_factory=list)
    tools_detected: list[str] = Field(default_factory=list)
    metadata: dict = Field(default_factory=dict)
    llm_summary: Optional[str] = None
    llm_updated_at: Optional[datetime] = None


class HoneypotEvent(BaseModel):
    id: Optional[int] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    attacker_ip: str
    port: int
    service: str
    event_type: str
    payload: Optional[str] = None
    profile_id: Optional[int] = None


class Approval(BaseModel):
    id: Optional[int] = None
    profile_id: int
    action: str
    status: str = "pending"
    summary: Optional[str] = None
    threat_id: Optional[int] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    resolved_at: Optional[datetime] = None
