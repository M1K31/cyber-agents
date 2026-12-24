"""AegisSIEM Daemon - Which addresses belong to the home network."""

from __future__ import annotations

import ipaddress
from typing import Optional

# Private, loopback and link-local. Not ``ipaddress.is_private``: that also covers
# ranges that are never used in a home, such as those for documentation.
HOME_NETWORKS = [
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
        "fc00::/7", "::1/128", "fe80::/10",
    )
]


def normalize_ip(text: str) -> Optional[str]:
    """The usual spelling of an address, or None if ``text`` is not one.

    An IPv4 address written as IPv6 (``::ffff:192.168.1.2``) becomes plain IPv4.
    """
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    return str(getattr(address, "ipv4_mapped", None) or address)


def is_home_address(ip: Optional[str]) -> bool:
    """True for an address inside the home network, False for any other text."""
    normal = normalize_ip(ip or "")
    return normal is not None and any(ipaddress.ip_address(normal) in network for network in HOME_NETWORKS)
