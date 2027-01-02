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
    urls: ['https://app.target.example.com/reports/*'],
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
  'nmap -A 10.0.0.5',
  'nmap -d -A -v 10.0.0.5',
  'nmap --exclude 10.0.0.1 10.0.0.128/25',
  'nmap --exclude=10.0.0.1 10.0.0.128/25',
  'nmap --dns-servers=8.8.8.8 10.0.0.5',
  'nmap 10.0.0.5,9',
  'naabu -host 10.0.0.5,10.0.0.6',
  'nmap app.target.example.com',
  'curl https://app.target.example.com/reports/2027?a=b',
  'curl -L -o out.txt -H "Authorization: Bearer $TOKEN" https://web.target.example.com/',
  'sqlmap -u https://app.target.example.com/reports/?id=1 --batch --dbms mysql',
  'ffuf -w words.txt -u https://app.target.example.com/reports/FUZZ',
  'nmap 10.0.0.5 2>&1 | tee out.txt',
  'nmap 10.0.0.5 &>out.txt',
  'nmap 10.0.0.5>out.txt 2>/dev/null',
  'nmap web.target.example.com.',
  'nmap --script-help vuln',
  'masscan --top-ports 10 10.0.0.5',
  'curl --help all',
  'curl -sSLo out.tar.gz https://web.target.example.com/out.tar.gz',
  'curl -sXPOST -d a=b https://web.target.example.com/ > out.txt',
  'wget -qO- https://web.target.example.com/',
  'nc -zvw 3 10.0.0.5 80',
  'curl "https://app.target.example.com/reports/?next=%2Fhome&filter[a]=b"',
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
  'nmap -A 8.8.8.8 10.0.0.5',
  'nmap -d 8.8.8.8 10.0.0.5',
  'nmap -oN -p 8.8.8.8 10.0.0.5',
  'curl -L example.net https://web.target.example.com/',
  'wget -c https://example.net/ https://web.target.example.com/',
  'medusa -h 10.0.0.5 -L 8.8.8.8',
  'masscan 10.0.0.5,8.8.8.8 -p80',
  'masscan 10.0.0.5 -c bad.txt',
  'nmap 10.0.0.5 134744072',
  'nmap web.target.example.com/24',
  'naabu -host 10.0.0.5,8.8.8.8',
  'sqlmap -g "inurl:id="',
  'curl https://app.target.example.com/admin',
  'curl https://app.target.example.com/reports/../admin',
  'curl https://app.target.example.com/reports/%2e%2e/admin',
  'curl "https://app.target.example.com/reports/{../admin,x}"',
  'curl https://app.target.example.com/reportsx',
  'curl http://app.target.example.com/reports/',
  'curl https://app.target.example.com:8443/reports/',
  'curl app.target.example.com/admin',
  'curl https://user@app.target.example.com/admin',
  'curl "https://app.target.example.com:x@app.target.example.com/reports/%2e%2e%2fadmin"',
  'nmap -sV scanme.sh 10.0.0.5',
  'nmap -sV 134744072 10.0.0.5',
  'nmap router 10.0.0.5',
  'nmap srv-gw 10.0.0.5',
  'nmap evil.com. 10.0.0.5',
  'nmap 10.0.0.5,router',
  'nmap mail.target.example.com.',
  'nmap b\u00fccher.example 10.0.0.5',
  'nmap 10.0.0.5 2>&1 8.8.8.8',
  'nmap 10.0.0.5 &>out.txt 8.8.8.8',
  'nmap 8.8.8.8>out.txt 10.0.0.5',
  'nmap 10.0.0.5 > out.txt 8.8.8.8',
  'echo "a>"&nmap 8.8.8.8',
  'nmap 10.0.0.5 > $(nmap 8.8.8.8)',
  'nmap -iL <(echo 8.8.8.8)',
  "nmap 10.0.0.5 > >(printf ')'; nmap 8.8.8.8)",
  'nmap 10.0.0.5 > >(printf \\); nmap 8.8.8.8)',
  'nmap 10.0.0.5 > >(echo "$(echo ")")"; nmap 8.8.8.8)',
  'echo "$(printf ok # \'\n)echo "; nmap 8.8.8.8',
  'echo "$(# it\'s (\nprintf ok)"; nmap 8.8.8.8',
  'echo "$(echo a\\\n#b)"; nmap 8.8.8.8',
  'echo "$(echo a#b \\#)"; nmap 8.8.8.8',
  'masscan --top-ports 8.8.8.8 10.0.0.5',
  'curl evil.com. https://web.target.example.com/',
  'curl srv-gw https://web.target.example.com/',
]) test(`refuses: ${command}`, () => assert.strictEqual(run(command, ACTIVE), 'deny'));

test('asks before a tool that takes its targets later', () => {
  assert.strictEqual(run('msfconsole', ACTIVE), 'ask');
});

for (const command of [
  'curl $URL',
  'curl "$(cat url.txt)"',
  'wget -i missing.txt',
  'wget -qi missing.txt',
  'curl 134744072 https://web.target.example.com/',
  'curl b\u00fccher.example https://web.target.example.com/',
  'curl --resolve web.target.example.com:443:8.8.8.8 https://web.target.example.com/',
]) test(`asks: ${command}`, () => assert.strictEqual(run(command, ACTIVE), 'ask'));

test('an exclusion that cannot be read stops scans of addresses', () => {
  const dir = project({ ...SCOPE, excluded_targets: { ip_ranges: ['10.0.0.1/33'] } });
  assert.strictEqual(run('nmap 10.0.0.5', dir), 'deny');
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
