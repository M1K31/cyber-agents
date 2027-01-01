'use strict';

const assert = require('node:assert');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const HOOK = path.join(__dirname, '..', '..', 'scripts', 'hooks', 'pre-command-scope-check.js');
const SCOPE = {
  engagement: { id: 'TEST', start_date: '2020-01-01T00:00:00Z', end_date: '2999-01-01T00:00:00Z' },
  authorized_targets: {
    ip_ranges: ['10.0.0.0/24', '192.168.1.0/24', '2001:db8:1::/48'],
    domains: ['*.target.example.com'],
    hosts: ['SRV-WEB01'],
  },
  excluded_targets: { ip_ranges: ['10.0.0.1/32'], domains: ['mail.target.example.com'], hosts: ['SRV-GW'] },
};

function project(scope = SCOPE) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scope-'));
  fs.mkdirSync(path.join(dir, 'scripts'));
  fs.writeFileSync(path.join(dir, 'scripts', 'authorized_scope.json'), typeof scope === 'string' ? scope : JSON.stringify(scope));
  fs.writeFileSync(path.join(dir, 'good.txt'), '10.0.0.5\nweb.target.example.com\n');
  fs.writeFileSync(path.join(dir, 'bad.txt'), '10.0.0.5\n8.8.8.8\n');
  return dir;
}

function run(command, dir, input) {
  const result = spawnSync('node', [HOOK], {
    cwd: dir,
    env: { ...process.env, CLAUDE_PROJECT_DIR: dir },
    input: input === undefined ? JSON.stringify({ tool_name: 'Bash', tool_input: { command } }) : input,
    encoding: 'utf-8',
  });
  if (result.status === 2) return 'error';
  assert.strictEqual(result.status, 0, result.stderr);
  return result.stdout ? JSON.parse(result.stdout).hookSpecificOutput.permissionDecision : 'silent';
}

const ACTIVE = project();

for (const command of [
  'nmap -sV 10.0.0.5',
  'nmap 10.0.0.128/25',
  'nmap 10.0.0.2-254',
  'nmap 192.168.1.9',
  'sudo nmap -sS -p 1-1000 -oN scan.txt 192.168.1.0/24',
  'nmap 2001:db8:1::5',
  'nmap web.target.example.com',
  'nmap srv-web01',
  'nmap -iL good.txt',
  'T=10.0.0.5; nmap $T',
  'nuclei -u https://web.target.example.com/login',
  'nc -zv 10.0.0.5 1-1000',
  'nmap 127.0.0.1',
  'nmap --version',
  'which nmap',
  'brew install nmap masscan',
  'git commit -m "nmap parser: handle 8.8.8.8"',
  'grep -r nmap docs/',
  'curl -s http://127.0.0.1:8088/api/status',
  'curl https://web.target.example.com/',
  'nc -l 4444',
  'python3 -c "import nmap; print(nmap.__version__)"',
  'docker pull instrumentisto/nmap',
  'ls -la',
]) test(`allows: ${command}`, () => assert.strictEqual(run(command, ACTIVE), 'silent'));

for (const command of [
  'nmap 8.8.8.8',
  'nmap 10.0.0.0/8',
  'nmap 10.0.0.0/24', // contains the excluded 10.0.0.1
  'nmap 10.0.0.1',
  'nmap 10.0.0-5.9',
  'nmap 192.168.2.1',
  'nmap 2001:db8:2::1',
  'nmap scanme.sh',
  'nmap scanme.nmap.org',
  'nmap mail.target.example.com',
  'nmap srv-gw',
  'nmap router',
  'nmap -iL bad.txt',
  'nmap -iLbad.txt',
  'nmap -iL missing.txt',
  'nmap -iR 100',
  'nmap $TARGET',
  'nmap $(cat bad.txt)',
  'cat bad.txt | xargs nmap',
  'nmap',
  'T=8.8.8.8; nmap $T',
  'sudo -u root /usr/bin/nmap 8.8.8.8',
  'proxychains4 -q nmap 8.8.8.8',
  'bash -c "nmap 8.8.8.8"',
  'echo $(nmap 8.8.8.8)',
  'ssh box "nmap $T"',
  'python3 -c "run(\'nmap 8.8.8.8\')"',
  'while read h; do nmap $h; done < bad.txt',
  'ls && nmap 8.8.8.8 &',
  'nc -zv 8.8.8.8 1-1000',
  'masscan 10.0.0.5-10.0.1.5 -p80',
  'hydra -l admin -P words.txt ssh://8.8.8.8',
  'sqlmap --url=http://victim.example.net/?id=1',
  'nmap 10.0.0.5 8.8.8.8',
  'curl https://example.net/',
]) test(`refuses: ${command}`, () => assert.strictEqual(run(command, ACTIVE), 'deny'));

test('asks before a tool that takes its targets later', () => {
  assert.strictEqual(run('msfconsole', ACTIVE), 'ask');
});

test('an expired engagement stops scans, but not everyday downloads', () => {
  const dir = project({ ...SCOPE, engagement: { ...SCOPE.engagement, end_date: '2021-01-01T00:00:00Z' } });
  assert.strictEqual(run('nmap 10.0.0.5', dir), 'deny');
  assert.strictEqual(run('curl https://pypi.org/simple/', dir), 'silent');
  assert.strictEqual(run('curl https://mail.target.example.com/', dir), 'deny');
  assert.strictEqual(run('nmap 127.0.0.1', dir), 'silent');
});

test('a scope file that cannot be read authorizes nothing', () => {
  const dir = project('{ broken');
  assert.strictEqual(run('nmap 10.0.0.5', dir), 'deny');
  assert.strictEqual(run('curl https://pypi.org/', dir), 'silent');
});

test('input that cannot be read blocks the command', () => {
  assert.strictEqual(run('', ACTIVE, 'not json'), 'error');
});
