# Privacy Policy

**Product**: Cyber Agents (`cyber-agents` & `AegisSIEM_Daemon`)  
**Owner & Maintainer**: Smart Industries LLC (Mikel Smart)  
**Effective Date**: December 2026  

---

## 1. Scope & Architecture
Cyber Agents (`cyber-agents`) is a **local-first cybersecurity agent harness and threat-analysis daemon** engineered by **Smart Industries LLC** (Mikel Smart). It runs locally on operator-controlled hardware (macOS, Linux) and integrates with `appEcosystem`, `AegisSIEM`, `AI-for-Survival`, and `OpenEye`.

## 2. Data Collection & Local Storage
All daemon state, threat records, attacker profiles, approval checkpoints, and audit logs remain **on your local machine** by default:
- **Local State Database**: Threat detections, syslog events, blocked IPs, and approval checkpoints are stored locally in SQLite (`~/.aegissiem/daemon.db` or configured state directory).
- **Router Logs from AegisSIEM**: If you run AegisSIEM and the ecosystem Hub, the daemon receives the security events in your router's logs from AegisSIEM through the Hub. They are stored like log lines it reads itself.
- **Credential Hygiene & Redaction**: Installed pre-execution and post-execution hooks (`credential-leak-guard.js`, `output-credential-redactor.js`, `pre-command-scope-check.js`) run locally to prevent secrets, API keys, and out-of-scope targets from leaking into command arguments, outputs, or LLM prompts.
- **Authentication Secrets**: Inter-service HMAC secrets (`~/.config/ecosystem/secret.env`) and optional cloud provider keys (`~/.config/ecosystem/provider_keys.json`) are stored locally with owner-only (`0600`) permissions and are never transmitted to Smart Industries LLC. The daemon creates the HMAC secret when it starts on a computer that has none, and never changes an existing file.

## 3. External Network Communications
Cyber Agents includes **no** telemetry beacons, analytics SDKs, or third-party tracking. Nothing is sent to Smart Industries LLC. Apart from the WHOIS and reverse DNS lookups in item 4, external communications are opt-in only:
1. **Local-First AI Routing**: By default, security analysis uses a local Ollama model (`http://localhost:11434`) with cloud fallback disabled (`allow_cloud_fallback: false`). Cloud LLM providers (Anthropic, OpenAI, Google Gemini) are invoked only when explicitly enabled by the administrator in the shared Ecosystem AI Profile.
2. **Optional Threat Intelligence MCP Servers**: Integrations with VirusTotal, Shodan, AbuseIPDB, NVD, or Slack run only when the operator explicitly configures their own API credentials and invokes those tools within authorized scope.
3. **Authorized Scope Enforcement**: Active reconnaissance or defensive verification tools operate strictly within operator-defined authorized network scopes.
4. **WHOIS and Reverse DNS Lookups (automatic)**: When the daemon detects a threat from a public IP address, it looks that address up with the system `whois` and `dig` tools, if the policy engine allows it. The address goes to the public WHOIS registries and to your configured DNS resolver, normally unencrypted. Private network addresses are never looked up.
5. **GeoIP Lookups (optional, off by default)**: The daemon can also ask the third-party service **ip-api.com** for the country, city and network owner of an attacking public IP address.
   - **What is sent**: that IP address. As with any web request, ip-api.com also sees your own public IP address. No log lines, account names or other data are sent.
   - **How it is sent**: over plain, unencrypted HTTP, because the service's free tier does not offer HTTPS. Anyone on the network path can see which address was looked up.
   - **How to turn it on**: use the **GeoIP lookups** switch in the dashboard, which needs your 6-digit code. Or set `geoip_lookup: true` in `~/.aegissiem-daemon/config.yml`, or `AEGISSIEM_GEOIP_LOOKUP=1` in the daemon's environment, then restart the daemon. The environment variable takes priority over the file.
   - **How to turn it off**: use the same switch, which takes effect at once. If `AEGISSIEM_GEOIP_LOOKUP` is set, the switch is locked: set the variable to `0` and restart the daemon. If you remove the variable instead, first set `geoip_lookup: false` in `config.yml`, because the daemon then goes by that file.
   - **Claude Code agents**: the Log Analyst agent is instructed to query ip-api.com only when you ask for a GeoIP lookup.
6. **Dashboard and API Access**: The daemon's web dashboard and HTTP API accept connections only from the same computer unless you enable network access (see `usage.md`).

## 4. Policy Engine, Provisional Containment & Step-Up Auth
- **Fail-Closed Policy Gating**: Every model-proposed mitigation or scanning request is evaluated by `ecosystem-policy` before execution. The model can never execute actions directly.
- **Provisional Containment with TTL Rollback**: Time-limited containment actions (e.g. temporary router firewall block) apply immediately with automated notification, subject to an automatic time-to-live (TTL) rollback timer. If an administrator does not explicitly confirm the action, it automatically reverts.
- **Step-Up Verification**: Permanent remediation actions or policy overrides require operator step-up authentication using a 6-digit Time-Based One-Time Password (TOTP).
- **Emergency Freeze**: Cyber Agents strictly respects `ecosystem.freeze` kill-switch directives from the mesh. Freeze prevents any **new** mutating or scanning action from starting; an action already in flight when Freeze arrives (for example a router block mid-SSH) may complete, but no further actions are taken until Freeze is lifted. The automatic TTL **rollback** of an already-active provisional block still proceeds during Freeze — reverting containment (an unblock) makes the system *less* restrictive, so it is not treated as a new mutating action.

## 5. Data Retention & Erasure
Operators retain full custody of all local files and databases. All local daemon state lives under `~/.aegissiem-daemon/` (overridable via `CYBER_HARNESS_STATE_DIR`): the SQLite database `aegissiem.db`, `config.yml`, the policy state `policy_state.json`, and the `vault/threat-data/` directory. Removing that directory permanently deletes all locally stored threat records and logs.

**Step-up enrollment is stored separately.** Removing the state directory does *not* remove operator step-up factors (TOTP secrets, passkeys, device keys). They live in a single file: the path in `CYBER_HARNESS_STEP_UP_PATH` when that variable is set, otherwise `step_up_credentials.json` inside the policy key directory described below. To fully erase this daemon's enrollment, delete that file as well; until you do, a restarted daemon still accepts the old factors.

> **Shared credentials — delete with care.** Step-up credentials and policy keys default to `~/.config/ecosystem/` (overridable via `ECOSYSTEM_POLICY_KEY_DIR`). This directory is **shared with other ecosystem services** (AegisSIEM, the hub, etc.); removing it also erases *their* step-up enrollment and can interrupt their authentication. Delete it only when decommissioning the whole ecosystem, not just this daemon.

## 6. Contact Information
For privacy inquiries or security disclosures, contact **Smart Industries LLC** (Owner: **Mikel Smart**).

