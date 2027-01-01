'use strict';

const assert = require('node:assert');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const test = require('node:test');

const HOOKS = path.resolve(__dirname, '../../scripts/hooks');
const project = () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hooks-'));
  fs.mkdirSync(path.join(dir, 'vault'));
  return dir;
};

function run(script, input, env = {}) {
  return new Promise((resolve) => {
    const child = spawn('node', [path.join(HOOKS, script)], { env: { ...process.env, ...env } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(JSON.stringify(input));
  });
}

test('addresses in tool output reach the project IOC list', async () => {
  const dir = project();
  const result = await run('ioc-extractor.js', {
    tool_name: 'Bash', tool_input: { command: 'cat log' }, tool_response: { stdout: 'login from 45.33.32.156 failed', stderr: '' },
  }, { CLAUDE_PROJECT_DIR: dir });
  assert.equal(result.code, 0);
  assert.match(fs.readFileSync(path.join(dir, 'vault/iocs.csv'), 'utf8'), /45\.33\.32\.156/);
});

test('a credential in the answer is reported without repeating it', async () => {
  const dir = project();
  const key = `AKIA${'ABCDEFGHIJKLMNOP'}`;
  const result = await run('post-session-sanitize.js', { last_assistant_message: `the key is ${key}` }, { CLAUDE_PROJECT_DIR: dir });
  const log = fs.readFileSync(path.join(dir, 'vault/sanitization-log.json'), 'utf8');
  assert.match(JSON.parse(result.stdout).systemMessage, /Possible credentials/);
  assert.ok(!result.stdout.includes(key) && !log.includes(key));
});

test('an ordinary answer is silent', async () => {
  const result = await run('post-session-sanitize.js', { last_assistant_message: 'all done' }, { CLAUDE_PROJECT_DIR: project() });
  assert.equal(result.stdout, '');
});

test('an open high threat is mentioned once per session', async () => {
  const server = http.createServer((req, res) => res.end(JSON.stringify([
    { id: 7, status: 'open', severity: 'HIGH', threat_type: 'brute_force', source_ip: '45.33.32.156' },
    { id: 6, status: 'open', severity: 'LOW', threat_type: 'scan', source_ip: '1.1.1.1' },
  ]))).listen(0, '127.0.0.1');
  await new Promise((r) => server.on('listening', r));
  const env = { AEGISSIEM_PORT: String(server.address().port), TMPDIR: project() };
  const first = await run('threat-data-watcher.js', { session_id: 'a' }, env);
  const second = await run('threat-data-watcher.js', { session_id: 'a' }, env);
  server.close();
  const text = JSON.parse(first.stdout).hookSpecificOutput.additionalContext;
  assert.match(text, /45\.33\.32\.156/);
  assert.doesNotMatch(text, /1\.1\.1\.1/);
  assert.equal(second.stdout, '');
});

test('no daemon means no message and no failure', async () => {
  const result = await run('threat-data-watcher.js', { session_id: 'b' }, { AEGISSIEM_PORT: '1' });
  assert.deepEqual([result.code, result.stdout], [0, '']);
});

test('a block that the Hub did not receive is not reported as published', async () => {
  const env = { ECOSYSTEM_REGISTRY_URL: 'http://127.0.0.1:1', CYBER_HARNESS_PYTHON: 'python3' };
  const result = await run('ecosystem-event-publisher.js', {
    tool_input: { command: 'ssh r "iptables -C INPUT -s 45.33.32.156 -j DROP || iptables -I INPUT -s 45.33.32.156 -j DROP"' },
  }, env);
  assert.match(result.stderr, /threat_blocked for 45\.33\.32\.156 was NOT published/);
});
