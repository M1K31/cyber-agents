#!/usr/bin/env node
'use strict';

/**
 * Threat Data Watcher Hook
 * Event: PreToolUse (any tool)
 *
 * Tells Claude about open HIGH and CRITICAL threats in the AegisSIEM daemon.
 * Each threat is mentioned once per session. Silent when the daemon is not running.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { readInput } = require('./lib/project-dir');

const API = `http://127.0.0.1:${process.env.AEGISSIEM_PORT || 8088}/api/threats?limit=50`;
const MAX_SHOWN = 5;

function seenFile(sessionId) {
  const id = String(sessionId || 'none').replace(/[^\w-]/g, '');
  return path.join(os.tmpdir(), `cyber-agents-threats-${id}.json`);
}

async function main() {
  const input = (await readInput()) || {};
  const response = await fetch(API, { signal: AbortSignal.timeout(1000) });
  if (!response.ok) return;

  const file = seenFile(input.session_id);
  let lastSeen = 0;
  try { lastSeen = Number(JSON.parse(fs.readFileSync(file, 'utf8'))) || 0; } catch { /* first call of this session */ }

  const open = (await response.json()).filter((t) => (
    t.status === 'open' && ['HIGH', 'CRITICAL'].includes(t.severity) && t.id > lastSeen
  ));
  if (open.length === 0) return;
  fs.writeFileSync(file, JSON.stringify(Math.max(...open.map((t) => t.id))), { mode: 0o600 });

  const lines = open.slice(0, MAX_SHOWN).map((t) => `- #${t.id} [${t.severity}] ${t.threat_type} from ${t.source_ip || 'unknown'}`);
  if (open.length > MAX_SHOWN) lines.push(`- and ${open.length - MAX_SHOWN} more`);
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      additionalContext: `Open threats in AegisSIEM (for information only):\n${lines.join('\n')}`,
    },
  }));
}

// Never in the way of a tool call: no daemon means nothing to say.
main().catch(() => {});
