#!/usr/bin/env node
'use strict';

/**
 * Ecosystem Event Publisher Hook
 * Event: PostToolUse (Bash)
 *
 * When a command blocks or unblocks an address with iptables, tells the
 * ecosystem Hub. The Hub accepts signed events only, so the message goes
 * through the harness's own Python module, which holds the signing code.
 */

const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { readInput } = require('./lib/project-dir');

const INSTALLED = path.join(
  process.env.CYBER_HARNESS_PREFIX || path.join(os.homedir(), '.local', 'share', 'cyber-harness'), 'venv', 'bin', 'python'
);
const PYTHON = process.env.CYBER_HARNESS_PYTHON || (fs.existsSync(INSTALLED) ? INSTALLED : 'python3');

// From a checkout the module is run in place; otherwise the installed package has it.
const CHECKOUT = path.resolve(__dirname, '..', '..');
const RUN_IN = fs.existsSync(path.join(CHECKOUT, 'daemon', 'publish_event.py')) ? CHECKOUT : os.homedir();

const EVENTS = [
  { type: 'security.threat_blocked', action: 'block', flag: '-I' },
  { type: 'security.threat_unblocked', action: 'unblock', flag: '-D' },
];

async function main() {
  const input = (await readInput()) || {};
  const command = String((input.tool_input && input.tool_input.command) || '');

  for (const { type, action, flag } of EVENTS) {
    const match = command.match(new RegExp(`ip6?tables\\s+${flag}\\s+INPUT\\s+-s\\s+(\\S+)\\s+-j\\s+DROP`));
    const ip = match && match[1].replace(/^['"]|['"]$/g, '');
    if (!ip || !net.isIP(ip)) continue;

    const result = spawnSync(PYTHON, ['-m', 'daemon.publish_event', type], {
      cwd: RUN_IN,
      input: JSON.stringify({ ip, action, method: 'ssh_iptables' }),
      encoding: 'utf-8',
      timeout: 8000,
    });
    const problem = result.error ? result.error.message : (result.stderr || '').trim().split('\n').pop();
    process.stderr.write(result.status === 0
      ? `[ecosystem] Published ${type} for ${ip}\n`
      : `[ecosystem] ${type} for ${ip} was NOT published: ${problem}\n`);
  }
}

main().catch((err) => process.stderr.write(`[ecosystem] ${err.message}\n`));
