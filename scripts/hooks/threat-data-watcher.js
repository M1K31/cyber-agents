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

const API = `http://127.0.0.1:${process.env.AEGISSIEM_PORT || 8088}/api/threats?status=open&severity=HIGH,CRITICAL&limit=500`;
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
  let shown = [];
  try { shown = [].concat(JSON.parse(fs.readFileSync(file, 'utf8'))); } catch { /* first call of this session */ }

  const open = (await response.json()).filter((t) => (
    t.status === 'open' && ['HIGH', 'CRITICAL'].includes(t.severity) && !shown.includes(t.id)
  ));
  if (open.length === 0) return;
  const now = open.slice(0, MAX_SHOWN);
  fs.writeFileSync(file, JSON.stringify([...shown, ...now.map((t) => t.id)]), { mode: 0o600 });

  const lines = now.map((t) => `- #${t.id} [${t.severity}] ${t.threat_type} from ${t.source_ip || 'unknown'}`);
  if (open.length > MAX_SHOWN) lines.push(`- and ${open.length - MAX_SHOWN} more, shown next time`);
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      additionalContext: `Open threats in AegisSIEM (for information only):\n${lines.join('\n')}`,
    },
  }));
}

// Never in the way of a tool call: no daemon means nothing to say.
main().catch(() => {});
