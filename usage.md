# Cyber Agents — Usage & Operational Guide

This guide covers operational lifecycle commands, autonomous daemon execution, dashboard interaction, and cross-application workflows with `appEcosystem`, `AegisSIEM`, and `AI-for-Survival`.

---

## 1. Service Lifecycle Management

The `cyber-agents` runtime includes both interactive Claude Code agent workflows and an autonomous background analysis daemon (`daemon.aegissiem_daemon`).

### Local Installation
```bash
# Build internal-disk venv and dependencies (no background service started)
./scripts/install-local.sh

# Optional: Install and enable persistent background LaunchAgent (macOS)
./scripts/install-local.sh --plist
```

### Running the Autonomous SOC Daemon
```bash
# Direct execution using the isolated runtime:
~/.local/share/cyber-harness/venv/bin/python -m daemon.aegissiem_daemon

# Environment overrides:
AEGISSIEM_PORT=8088 \
AEGISSIEM_API_HOST=127.0.0.1 \
OLLAMA_URL="http://127.0.0.1:11434" \
AI_MODEL="security_analysis:heretic-llama3.1-8b-q4" \
~/.local/share/cyber-harness/venv/bin/python -m daemon.aegissiem_daemon
```

### Network Access to the Dashboard and API

The dashboard and HTTP API accept connections only from the same computer (`127.0.0.1`) by default. Many read-only pages, such as threats, blocked addresses and attacker profiles, need no sign-in, so open them to a network only if you trust everyone on it.

To reach them from other devices, use one of these and restart the daemon:

| Setting | Where | Effect |
|---------|-------|--------|
| `AEGISSIEM_API_HOST=0.0.0.0` | Environment | Listen on all interfaces |
| `api_host: "0.0.0.0"` | `~/.aegissiem-daemon/config.yml` | Listen on all interfaces |
| `ECOSYSTEM_MODE=lan` | Environment | Listen on all interfaces, like the other ecosystem services |

If more than one is set, the first in this table wins. For example, `api_host: "127.0.0.1"` keeps this daemon private even when `ECOSYSTEM_MODE=lan`. The background service installed with `--plist` does not read your shell's environment, so use `config.yml` for it.

You can also give the address of a single interface. The daemon then listens on that address and on `127.0.0.1`, so local tools keep working.

The UDP syslog listener and the honeypots are not affected: routers and scanners must be able to reach them, so they always listen on all interfaces.

### Router Logs

**With AegisSIEM and the ecosystem Hub, there is nothing to set up.** While all three are running, AegisSIEM sends the security events in your router's logs here through the Hub: sign-ins to the router (failed, blocked by captcha, and successful), Wi-Fi deauthentication and DNS rebinding.

**Without AegisSIEM**, let the daemon read the logs itself. Set this in `~/.aegissiem-daemon/config.yml` and restart the daemon:

```yaml
syslog_mode: file                # "file" (default) or "udp"
syslog_path: /var/log/syslog     # file mode: the log to follow
syslog_udp_port: 514             # udp mode: the port your router sends to
```

In file mode the daemon reads lines added after it starts, and keeps following the log when it is rotated or truncated.

You can use both. An event that arrives directly and from AegisSIEM within an hour counts once.

The dashboard shows above the **Threats** table when the last log line arrived and where it came from. If it says that no router logs have been received yet, an empty table does not mean that all is clear. This starts again each time the daemon restarts. AegisSIEM sends security events only, so on a quiet network it can take a while for the first one to arrive. The same details are under `router_logs` in `/api/status`. There, `receiving` says whether lines arrive from any source, while `source`, `path`, `port` and `available` describe only the daemon's own log file or UDP port.

DNS rebinding raises one alert a day for each name, however often the router repeats the line.

### Failed Router Sign-Ins

Five failed sign-ins to the router within an hour, or ten in total, raise a HIGH alert. A successful sign-in after three or more failures raises a CRITICAL one. One or two mistyped passwords raise nothing.

- **Addresses on the internet** are blocked automatically: three hours after a HIGH alert, and at once after a CRITICAL one. To stop a block, resolve the alert within the three hours. They are counted from the moment the log line arrives, so a wrong clock in the router does not change them. When you update from an older version, alerts that are still open get three hours from the first start.
- **Devices on your home network** are never blocked automatically because of these alerts. The alert has the same severity and says so. You can still block the device yourself with **Block** in the **Threats** table.

Home addresses are private, link-local and loopback ones, such as `192.168.x.x`, `10.x.x.x`, `fd..` and `fe80..`. A device at home that reaches the router with a public IPv6 address cannot be told apart from one on the internet, and is treated like one.

### GeoIP Lookups (Optional)

By default, attacker profiles are filled in from WHOIS and reverse DNS. To add city and network (ASN) details from ip-api.com for attackers detected from then on, turn on GeoIP lookups in the dashboard: enter your 6-digit code at the top of the page, then use the **GeoIP lookups** switch under **Attacker Profiles**. It takes effect at once and is saved to `~/.aegissiem-daemon/config.yml`.

You can also set it in that file yourself and restart the daemon:

```yaml
geoip_lookup: true
```

Or set `AEGISSIEM_GEOIP_LOOKUP=1` in the environment, which takes priority over the file and locks the dashboard switch. Each attacking public IP address is then sent to ip-api.com over unencrypted HTTP, because its free tier has no HTTPS. See section 3 of [`PRIVACY.md`](PRIVACY.md).

To turn lookups off, use the same switch. If the environment variable is set, set it to `0` and restart the daemon. If you remove it instead, first set `geoip_lookup: false` in `config.yml`, because the daemon then goes by that file.

### Stopping the Service
```bash
# If installed via LaunchAgent:
launchctl bootout "gui/$(id -u)/com.smartindustries.cyber-harness"

# If running directly:
pkill -f "daemon.aegissiem_daemon"
```

---

## 2. Web Dashboard & Apple HIG Control Plane

The daemon hosts a real-time SOC triage dashboard on port **8088**:

👉 **`http://127.0.0.1:8088/dashboard`**

### Dashboard Features
- **Stat Cards**: Real-time counters for Open Threats, Blocked IPs, Active Profiles, 24h Honeypot Events, and Pending Approvals.
- **Apple HIG Web Components**:
  - `<ecosystem-policy-bar>`: Displays current policy posture (`normal`, `incident`, `emergency`, `survival`, `freeze`).
  - `<ecosystem-override-modal>`: Allows authenticated administrators to request situational exceptions or temporary policy bypasses.
    - **Restrictions: Off** does not switch Cyber Agents off. It lets the daemon act without asking for confirmation, so a block stays until you remove it instead of ending after 24 hours. Only **Freeze** stops it from blocking.
    - A Freeze in the ecosystem Hub also freezes this daemon. **Restrictions: Off** in the Hub does not change it; set that in this dashboard.
- **Router Log Status**: Shows when the last router log line arrived and where it came from, or that none has arrived yet.
- **GeoIP Lookups Switch**: Turns ip-api.com lookups for attacker profiles on or off. Off by default; needs a 6-digit code to change.
- **Two-Factor Step-Up Authentication**:
  - Click **Setup 2FA** to generate a local RFC 6238 TOTP seed.
  - Codes need the shared secret in `~/.config/ecosystem/secret.env`. The daemon creates it on first start and never changes an existing file. If the dashboard answers a code with error 503, the secret is missing or unusable, and the daemon's log says why.
  - Enter 6-digit TOTP code in the top header to authorize privileged action classes (`contain`, `remediate`, `system_change`).

---

## 3. Slash Commands & Interactive Agent Workflows

In Claude Code, invoke cybersecurity workflows using slash commands or direct delegation:

```bash
# Reconnaissance workflow (nmap profiles: quick, standard, full, stealth)
/scan 192.168.1.0/24

# Threat hunting from raw syslog, auth log, or PCAP snippet
/hunt "Mar 04 03:55:16 router dropbear[1842]: Bad password attempt for 'root' from 45.227.253.13"

# Delegate to specialized role
"Use threat-hunter to correlate recent SSH brute-force attempts with Sigma rule matches."
```

---

## 4. Cross-Application Integration Examples

### Example 1: Autonomous Triage of AegisSIEM Syslog Events
`cyber-agents` tails router syslogs ingested by `AegisSIEM` or listens for canonical `security.threat` events over the ecosystem mesh:

This example shows the **policy decision** only: `engine.decide()` returns a
verdict; it does not itself block anything. Your code acts on the result (the
`allow` branch is where you would apply the block and schedule rollback).

```python
import asyncio

from daemon.ecosystem_bridge import get_policy_engine, get_approval_queue
from ecosystem_policy import ActionRequest


async def triage_threat():
    # 1. Ingest threat detected by AegisSIEM
    threat = {
        "source_ip": "45.227.253.13",
        "threat_type": "brute_force",
        "severity": "HIGH",
        "attempts": 25392,
    }

    # 2. Check the proposed containment against ecosystem policy
    engine = get_policy_engine()
    action = ActionRequest(
        actor="cyber-agents/triage-daemon",
        model="security_analysis:local-llama3",
        action="block_ip",
        action_class="contain",
        target={"ip": threat["source_ip"]},
        rationale="Repeated brute force exceeding 25,000 attempts.",
    )

    decision = engine.decide(action)
    if decision.result in ("allow", "allow_and_notify"):
        # Apply your temporary block and schedule automated rollback here.
        print(f"Action allowed: {decision.notice}")
    elif decision.result == "require_approval":
        # Submit to the approvals queue; surfaces in AegisSIEM and Control Plane UIs.
        queue = get_approval_queue()
        await queue.enqueue(action, deadline=decision.deadline)


asyncio.run(triage_threat())
```

---

### Example 2: Correlating with AI-for-Survival Offline RAG
When investigating zero-day behaviors or unmapped techniques, `cyber-agents` queries `AI-for-Survival` for offline defense playbooks:

```python
import httpx

async def lookup_mitre_guidance(technique_id: str):
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            "http://127.0.0.1:8000/api/knowledge/search",
            json={"query": f"MITRE ATT&CK {technique_id} containment and forensic steps", "top_k": 1}
        )
        if resp.status_code == 200:
            return resp.json()["results"][0]["content"]
    return "No offline playbook found."
```

---

### Example 3: Initiating Endpoint Forensic Verification with ZBT
If an internal endpoint is suspected of compromise, `cyber-agents` requests an authorized scan via the central `ScanRunner`:

```python
import asyncio

import httpx
from ecosystem_auth.tokens import sign_request, get_ecosystem_secret


async def request_scan():
    secret = get_ecosystem_secret()
    url = "http://127.0.0.1:8500/scans/run"
    payload = {
        "device_id": "example-workstation",
        "profile": "standard",
        "reason": "Correlated lateral movement alert",
    }

    headers = sign_request("POST", url, secret, payload)
    async with httpx.AsyncClient() as client:
        res = await client.post(url, json=payload, headers=headers)
        scan_job = res.json()
        print(f"Enqueued forensic audit: {scan_job['scan_id']}")


asyncio.run(request_scan())
```

