"""Send one signed event to the ecosystem Hub: ``python -m daemon.publish_event TYPE < data.json``."""
from __future__ import annotations

import json
import os
import sys
from typing import Any

import httpx

SOURCE = "aegissiem_daemon"


def registry_url() -> str:
    return os.environ.get("ECOSYSTEM_REGISTRY_URL", "http://localhost:8500").rstrip("/")


def publish(event_type: str, data: dict[str, Any], *, timeout: float = 5) -> httpx.Response:
    """POST a signed event. The Hub checks the signature inside the event itself."""
    from ecosystem_auth.tokens import get_ecosystem_secret
    from ecosystem_client.contracts import build_event_envelope_v2

    envelope = build_event_envelope_v2(event_type, SOURCE, data, get_ecosystem_secret())
    return httpx.post(f"{registry_url()}/events/publish", json=envelope, timeout=timeout)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python -m daemon.publish_event TYPE < data.json", file=sys.stderr)
        return 2
    try:
        response = publish(sys.argv[1], json.load(sys.stdin))
    except Exception as exc:
        print(f"{exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 1
    if response.is_success:
        return 0
    print(f"the Hub answered {response.status_code}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
