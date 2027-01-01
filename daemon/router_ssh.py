"""AegisSIEM Daemon - SSH-based iptables management for ASUS routers via asyncssh."""

from __future__ import annotations

import asyncio
import logging
import os
import shlex
from pathlib import Path
from typing import Optional

import asyncssh

logger = logging.getLogger(__name__)

DEFAULT_SSH_CONNECT_TIMEOUT = 10.0
COMMAND_TIMEOUT = 15.0
DEFAULT_KNOWN_HOSTS_PATH = "~/.aegissiem/known_hosts"


def _resolve_known_hosts_path(known_hosts_path: Optional[str] = None) -> Path:
    raw = (
        known_hosts_path
        or os.environ.get("ROUTER_SSH_KNOWN_HOSTS")
        or DEFAULT_KNOWN_HOSTS_PATH
    )
    return Path(raw).expanduser()


async def _ssh_connect(
    host: str,
    username: str = "admin",
    key_file: Optional[str] = None,
    port: int = 22,
    *,
    connect_timeout: float = DEFAULT_SSH_CONNECT_TIMEOUT,
    known_hosts_path: Optional[str] = None,
    allow_unverified_host_key: bool = False,
) -> asyncssh.SSHClientConnection:
    """Create an SSH connection to the router with connect timeout and pinned host keys.

    Fail-closed by default: requires a pinned ``known_hosts`` file so MITM
    attacks on the management LAN are rejected.
    """
    opts: dict = {
        "host": host,
        "username": username,
        "port": port,
        "connect_timeout": float(connect_timeout),
        "login_timeout": float(connect_timeout),
    }
    if allow_unverified_host_key:
        logger.warning("Connecting to router %s:%d with host key verification disabled", host, port)
        opts["known_hosts"] = None
    else:
        kh_path = _resolve_known_hosts_path(known_hosts_path)
        if not kh_path.is_file():
            raise PermissionError(
                f"Router SSH known_hosts file not found at {kh_path}. "
                f"Pin the router host key first (e.g. ssh-keyscan -p {port} {host} >> {kh_path})."
            )
        opts["known_hosts"] = str(kh_path)

    if key_file:
        opts["client_keys"] = [str(Path(key_file).expanduser())]
    return await asyncio.wait_for(asyncssh.connect(**opts), timeout=float(connect_timeout) + 5.0)


async def _run_command(
    host: str,
    command: str,
    username: str = "admin",
    key_file: Optional[str] = None,
    port: int = 22,
    retries: int = 1,
    *,
    connect_timeout: float = DEFAULT_SSH_CONNECT_TIMEOUT,
    known_hosts_path: Optional[str] = None,
) -> tuple[bool, str]:
    """Run a command on the router via SSH with retry.

    Returns:
        (success, output_or_error)
    """
    for attempt in range(retries + 1):
        try:
            async with await _ssh_connect(
                host,
                username,
                key_file,
                port,
                connect_timeout=connect_timeout,
                known_hosts_path=known_hosts_path,
            ) as conn:
                result = await asyncio.wait_for(conn.run(command, check=False), COMMAND_TIMEOUT)
                output = (result.stdout or "") + (result.stderr or "")
                if result.exit_status == 0:
                    return True, output.strip()
                else:
                    logger.warning(
                        "Command failed (attempt %d/%d) on %s: %s -> %s",
                        attempt + 1, retries + 1, host, command, output.strip(),
                    )
        except (asyncssh.Error, OSError, PermissionError, asyncio.TimeoutError) as e:
            logger.warning(
                "SSH error (attempt %d/%d) connecting to %s: %s",
                attempt + 1, retries + 1, host, e,
            )
            if attempt == retries:
                return False, str(e)

    return False, "Max retries exceeded"


async def block_ip(
    ip: str,
    host: str,
    username: str = "admin",
    key_file: Optional[str] = None,
    port: int = 22,
) -> bool:
    """Block an IP on the router using iptables INPUT and FORWARD rules.

    Args:
        ip: IP address to block.
        host: Router hostname or IP.
        username: SSH username.
        key_file: Path to SSH private key.
        port: SSH port.

    Returns:
        True if both rules were applied successfully.
    """
    # Quote the IP: it is interpolated into a shell command run over SSH, and
    # the caller is not the only path that reaches here (auto-block feeds it too).
    q = shlex.quote(ip)
    # iptables only holds IPv4 rules; an IPv6 address needs ip6tables or the
    # command simply fails and the address is never blocked.
    binary = "ip6tables" if ":" in ip else "iptables"
    cmd_input = f"{binary} -C INPUT -s {q} -j DROP 2>/dev/null || {binary} -I INPUT -s {q} -j DROP"
    cmd_forward = f"{binary} -C FORWARD -s {q} -j DROP 2>/dev/null || {binary} -I FORWARD -s {q} -j DROP"

    success_input, out1 = await _run_command(host, cmd_input, username, key_file, port)
    success_forward, out2 = await _run_command(host, cmd_forward, username, key_file, port)

    if success_input and success_forward:
        logger.info("Blocked IP %s on %s", ip, host)
        return True
    else:
        logger.error("Failed to fully block IP %s on %s: INPUT=%s FORWARD=%s", ip, host, out1, out2)
        return False


async def unblock_ip(
    ip: str,
    host: str,
    username: str = "admin",
    key_file: Optional[str] = None,
    port: int = 22,
) -> bool:
    """Remove the DROP rules for an IP and confirm they are gone.

    Returns True only when the router was reached and, for both INPUT and
    FORWARD, a follow-up ``-C`` check reports that no matching rule remains.
    An unreachable router, a rule that is still present, or a check that could
    not be evaluated (lock held, iptables without ``-C``) all return False:
    callers must never tell an operator an IP is unblocked on that basis.

    The same rule can have been inserted more than once (a re-applied block),
    so deletion loops until ``-D`` finds nothing left to delete.
    """
    q = shlex.quote(ip)
    # iptables only holds IPv4 rules; an IPv6 address has to be checked with
    # ip6tables or the check can never come back conclusive.
    binary = "ip6tables" if ":" in ip else "iptables"

    states: dict[str, str] = {}
    for chain in ("INPUT", "FORWARD"):
        rule = f"{chain} -s {q} -j DROP"
        command = (
            f"while {binary} -D {rule} 2>/dev/null; do :; done; "
            f"{binary} -C {rule} 2>/dev/null; rc=$?; "
            'if [ "$rc" -eq 0 ]; then echo PRESENT; '
            'elif [ "$rc" -eq 1 ]; then echo ABSENT; '
            "else echo UNKNOWN; fi"
        )
        reached, output = await _run_command(host, command, username, key_file, port)
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        states[chain] = (lines[-1] if lines else "NO-OUTPUT") if reached else "UNREACHABLE"

    confirmed = all(state == "ABSENT" for state in states.values())
    if confirmed:
        logger.info("Unblocked IP %s on %s", ip, host)
    else:
        logger.error(
            "Could not confirm unblock of IP %s on %s: INPUT=%s FORWARD=%s",
            ip, host, states["INPUT"], states["FORWARD"],
        )
    return confirmed


async def rule_present(
    ip: str,
    host: str,
    username: str = "admin",
    key_file: Optional[str] = None,
    port: int = 22,
) -> Optional[bool]:
    """Whether the router holds both DROP rules for an IP; None when it could not tell."""
    q = shlex.quote(ip)
    binary = "ip6tables" if ":" in ip else "iptables"
    command = "; ".join(
        f"{binary} -C {chain} -s {q} -j DROP 2>/dev/null; echo {chain}=$?" for chain in ("INPUT", "FORWARD")
    )
    reached, output = await _run_command(host, command, username, key_file, port)
    codes = dict(line.strip().split("=", 1) for line in output.splitlines() if "=" in line)
    found = [codes.get(chain) for chain in ("INPUT", "FORWARD")]
    if not reached or any(code not in ("0", "1") for code in found):
        return None
    return found == ["0", "0"]


async def reapply_blocks(
    blocked_ips: list[str],
    host: str,
    username: str = "admin",
    key_file: Optional[str] = None,
    port: int = 22,
) -> int:
    """Re-apply all block rules (e.g., after router reboot).

    Args:
        blocked_ips: List of IP addresses to block.
        host: Router hostname or IP.
        username: SSH username.
        key_file: Path to SSH private key.
        port: SSH port.

    Returns:
        Number of IPs successfully blocked.
    """
    success_count = 0
    for ip in blocked_ips:
        if await block_ip(ip, host, username, key_file, port):
            success_count += 1

    logger.info("Reapplied blocks: %d/%d successful on %s", success_count, len(blocked_ips), host)
    return success_count
