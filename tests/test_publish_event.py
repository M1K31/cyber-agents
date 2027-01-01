"""Events sent from the hook and the MCP server carry the signature the Hub checks."""
import httpx

from daemon import publish_event


def test_event_is_signed(monkeypatch):
    monkeypatch.setattr("ecosystem_auth.tokens.get_ecosystem_secret", lambda: "s" * 64)
    sent = {}

    def post(url, json, timeout):
        sent.update(url=url, body=json)
        return httpx.Response(200)

    monkeypatch.setenv("ECOSYSTEM_REGISTRY_URL", "http://hub:9/")
    monkeypatch.setattr(publish_event.httpx, "post", post)
    assert publish_event.publish("security.threat_blocked", {"ip": "192.0.2.1"}).is_success
    assert sent["url"] == "http://hub:9/events/publish"
    assert sent["body"]["signature"]
    assert sent["body"]["data"] == {"ip": "192.0.2.1"}
