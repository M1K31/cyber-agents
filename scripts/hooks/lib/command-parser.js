'use strict';

/**
 * Finds security tools in a shell command, and what they are aimed at.
 *
 * This is not a shell. Anything it cannot follow, such as a variable or a list
 * that it cannot open, is reported as unreadable so that the caller can refuse.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { toRange } = require('./ip-ranges');

const SCANNERS = [
  'nmap', 'masscan', 'rustscan', 'zmap', 'naabu',
  'nuclei', 'nikto', 'gobuster', 'ffuf', 'feroxbuster',
  'hydra', 'medusa', 'patator', 'sqlmap', 'wpscan',
  'impacket-psexec', 'impacket-wmiexec', 'impacket-smbexec', 'impacket-secretsdump',
  'crackmapexec', 'netexec', 'nxc', 'enum4linux', 'enum4linux-ng',
  'nc', 'ncat', 'netcat',
];
const INTERACTIVE = ['msfconsole'];
const LOCAL_ONLY = ['msfvenom', 'msfdb']; // build or manage things on this computer
const EVERYDAY = ['curl', 'wget'];
const TOOLS = new Set([...SCANNERS, ...INTERACTIVE, ...LOCAL_ONLY, ...EVERYDAY]);

/** Commands that only mention a tool's name: "brew install nmap", "git commit -m 'nmap parser'". */
const MENTIONS = new Set([
  'which', 'type', 'whereis', 'whatis', 'man', 'info', 'hash', 'echo', 'printf',
  'brew', 'apt', 'apt-get', 'dnf', 'yum', 'pacman', 'pip', 'pip3', 'npm', 'go', 'gem',
  'git', 'gh', 'grep', 'egrep', 'rg', 'ugrep', 'ls', 'cat', 'head', 'tail', 'less', 'wc', 'sed',
  'cd', 'mkdir', 'touch', 'cp', 'mv', 'rm', 'pgrep', 'pkill', 'killall',
]);

/** Programs that run a word as a command of its own. */
const RUNS_TEXT = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'sudo', 'env', 'eval', 'ssh', 'watch', 'xargs', 'timeout', 'nohup', 'tmux', 'screen', 'docker', 'su']);

const list = (text) => text.trim().split(/\s+/);
const IMPACKET = list('-hashes -port -codec -aesKey -share -file -path -outputfile -system -sam -security -ntds -just-dc-user');
const NETEXEC = list('-u -p -H -d -x -X -M -o -t --port --threads --timeout --exec-method --server-port -id');
const NETCAT = list('-p -w -s -i -I -O -T -e -c -X -q -g -G -o --source-port --wait --idle-timeout --exec --sh-exec');

/**
 * Flags that take the next word as a file or a setting, for each tool. That word is skipped, so a
 * flag belongs here only if the tool always takes a value for it. When in doubt, leave it out: the
 * word is then checked as a target. Flags that make the tool contact the address stay out as well.
 */
const VALUE_FLAGS = {
  nmap: list(`-p -e -g -D -S -T -oN -oX -oG -oA -oS --script --script-args --script-args-file --exclude --excludefile
    --exclude-ports --top-ports --port-ratio --max-rate --min-rate --max-retries --host-timeout --scan-delay --max-scan-delay
    --min-hostgroup --max-hostgroup --min-parallelism --max-parallelism --min-rtt-timeout --max-rtt-timeout --initial-rtt-timeout
    --dns-servers --source-port --data --data-string --data-length --ttl --mtu --spoof-mac --ip-options --stylesheet --datadir
    --version-intensity --stats-every --scanflags`),
  masscan: list(`-p --ports --rate --max-rate --exclude --excludefile -oX -oG -oJ -oL -oB --output-filename --output-format -e
    --adapter --adapter-ip --adapter-port --adapter-mac --source-ip --source-port --router-mac --shard --seed --wait --retries --ttl
    --http-user-agent --interface --connection-timeout --hello --rotate --rotate-dir --rotate-size --pcap-payloads
    --nmap-payloads --http-method --http-url --http-header --capture --nocapture`),
  rustscan: list('-p --ports -r --range -b --batch-size -t --timeout -u --ulimit --scripts --scan-order --tries -e --exclude-ports -x --exclude-addresses'),
  zmap: list(`-p --target-port -o --output-file -r --rate -B --bandwidth -n --max-targets -N --max-results -t --max-runtime -c
    --cooldown-time -e --seed -b --blacklist-file --blocklist-file -i --interface -G --gateway-mac -S --source-ip -s --source-port
    -M --probe-module -O --output-module -f --output-fields -T --sender-threads -P --probes -v --verbosity -l --log-file -L
    --log-directory -m --metadata-file -u --status-updates-file`),
  naabu: list(`-p -port -tp -top-ports -ep -exclude-ports -pf -ports-file -rate -c -o -output -eh -exclude-hosts -ef -exclude-file
    -i -interface -r -resolvers -timeout -retries -s -scan-type -source-ip -nmap-cli`),
  nuclei: list(`-t -templates -w -workflows -tags -etags -itags -id -eid -et -it -s -severity -es -pt -ept -a -author -tc -o -output
    -H -header -V -var -rl -rate-limit -c -concurrency -bs -bulk-size -timeout -retries -r -resolvers -eh -exclude-hosts -srd
    -store-resp-dir -me -je -jle -se -config -rc -report-config -json-export -jsonl-export -markdown-export -sarif-export`),
  nikto: list(`-p -port -o -output -F -Format -T -Tuning -C -Cgidirs -D -Display -e -evasion -id -timeout -useragent -vhost -root
    -maxtime -Pause -Plugins -until -mutate`),
  gobuster: list(`-w --wordlist -o --output -t --threads -x --extensions -s --status-codes -b --status-codes-blacklist -H --headers
    -a --useragent -c --cookies -U --username -P --password -m --method --timeout --delay --exclude-length`),
  ffuf: list(`-w -o -of -od -H -X -b -d -mc -ml -mr -ms -mw -mt -fc -fl -fr -fs -fw -ft -t -p -rate -timeout -e -recursion-depth
    -maxtime -maxtime-job -mode -enc -input-num -input-shell`),
  feroxbuster: list(`-w --wordlist -o --output -t --threads -x --extensions -H --headers -s --status-codes -C --filter-status -d
    --depth -m --methods -a --user-agent -b --cookies -Q --query -S --filter-size -W --filter-words -N --filter-lines -X
    --filter-regex -L --scan-limit --rate-limit --time-limit -T --timeout --data`),
  hydra: list('-l -L -p -P -C -o -b -t -T -w -W -c -s -x -m'),
  medusa: list('-u -U -p -P -C -O -e -M -m -n -t -T -g -r -R -c -Z'),
  patator: list('-x -t -l -L --rate-limit --timeout --max-retries'),
  sqlmap: list(`-p -D -T -C -U -X -A -H --data --cookie --user-agent --referer --header --headers --method --dbms --os --level
    --risk --technique --threads --tamper --output-dir --delay --timeout --retries --prefix --suffix --string --not-string --regexp
    --sql-query --os-cmd --file-read --file-write --file-dest --param-del --time-sec --union-cols`),
  wpscan: list(`-o --output -f --format -U --usernames -P --passwords -t --max-threads --api-token --plugins-detection
    --password-attack --user-agent --ua --http-auth --cookie-string --throttle --request-timeout --connect-timeout`),
  crackmapexec: NETEXEC, netexec: NETEXEC, nxc: NETEXEC,
  'impacket-psexec': IMPACKET, 'impacket-wmiexec': IMPACKET, 'impacket-smbexec': IMPACKET, 'impacket-secretsdump': IMPACKET,
  enum4linux: list('-u -p -R -k -w -s -K'),
  'enum4linux-ng': list('-u -p -w -k -s -K -oJ -oY -oA -t'),
  nc: NETCAT, ncat: NETCAT, netcat: NETCAT,
  curl: list(`-A -b -c -C -d -D -e -E -F -H -m -o -Q -r -t -T -u -U -w -X -y -Y -z --user-agent --cookie --cookie-jar --continue-at
    --data --data-raw --data-binary --data-urlencode --json --dump-header --referer --cert --key --cacert --capath --form --header
    --max-time --connect-timeout --output --output-dir --range --upload-file --user --proxy-user --write-out --request --retry
    --retry-delay --retry-max-time --limit-rate --max-redirs --max-filesize --ciphers --stderr --trace --trace-ascii --trace-config
    --interface --noproxy --local-port --tls-max --tls13-ciphers --curves --crlfile --pinnedpubkey --cert-type --key-type --pass
    --form-string --url-query --request-target --variable --proto --proto-default --proto-redir --unix-socket --quote --time-cond
    --speed-limit --speed-time --rate --parallel-max --oauth2-bearer --aws-sigv4 --netrc-file --etag-save --etag-compare
    --expect100-timeout --keepalive-time --happy-eyeballs-timeout-ms --create-file-mode --mail-from --mail-rcpt --login-options`),
  wget: list(`-O -o -a -P -U -t -T -w -Q -e -A -R -D -I -X -l --output-document --output-file --append-output --directory-prefix
    --user-agent --tries --timeout --wait --quota --execute --accept --reject --domains --level --header --user --password
    --post-data --post-file --body-data --body-file --method --limit-rate --referer --load-cookies --save-cookies
    --ca-certificate --ca-directory --certificate --certificate-type --private-key --private-key-type --secure-protocol --progress
    --waitretry --read-timeout --connect-timeout --dns-timeout --max-redirect --cut-dirs --default-page --restrict-file-names
    --include-directories --exclude-directories --accept-regex --reject-regex --regex-type --bind-address --prefer-family
    --start-pos --rejected-log --http-user --http-password --local-encoding --remote-encoding --follow-tags --ignore-tags`),
};

/** Flags that take the next word only when it is a number. */
const NUMBER_FLAGS = { masscan: ['--top-ports'] };

/** Flags whose next word is a file with targets, for each tool that has one. */
const LIST_FLAGS = {
  nmap: ['-iL'], masscan: ['-iL', '--includefile', '-c', '--conf'], nuclei: ['-l', '-list'], naabu: ['-l', '-list'],
  hydra: ['-M'], medusa: ['-H'], sqlmap: ['-m'], wget: ['-i', '--input-file'], curl: ['-K', '--config'],
  zmap: ['-I', '--list-of-ips-file', '-w', '--whitelist-file', '--allowlist-file'],
};
/** Flags that lead to targets which are not in the command. */
const HIDDEN_TARGET_FLAGS = {
  nmap: { '-iR': 'picks random targets' },
  sqlmap: { '-g': 'takes its targets from a search engine' },
  curl: { '--resolve': 'sends the request to another address', '--connect-to': 'sends the request to another address' },
};
/** Tools that take a bare number, such as 134744072, as an address. */
const ADDRESS_SCANNERS = new Set(['nmap', 'masscan', 'zmap', 'naabu', 'rustscan']);

/** Tools where "-sSLo file" means "-s -S -L -o file". */
const JOINS_FLAGS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'hydra']);

const INFO_FLAGS = new Set(['-h', '--help', '-V', '--version', '-version', '--update-templates', '-update-templates', '-ut', '--script-updatedb', '--script-help']);

const HOSTNAME = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/i;
const URL_HOST = /^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@]*@)?(\[[^\]]+\]|[^/?#:]+)/i;
const LABEL = /^[a-z][a-z0-9_-]*$/i;
const FILE_LIKE = /\.(exe|dll|ps1|sh|py|rb|js|json|xml|txt|csv|md|log|conf|cfg|yar|yml|yaml|ini|bat|vbs|jar|zip|gz|tar|bin|raw|pcap|cap|html|nse|lst|dic|key|pem|nmap|gnmap)$/i;

/** Split into simple commands, each a list of words without their quotes and without redirections. */
function splitCommands(text) {
  const commands = [[]];
  const nested = [];
  let word = null;
  let quote = null;
  let redirected = false; // the next word is the file of a redirection
  const push = () => {
    if (word === null) return;
    if (!redirected) commands[commands.length - 1].push(word);
    redirected = false;
    word = null;
  };
  const next = () => { push(); redirected = false; commands.push([]); };

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\\' && quote !== "'") {
      if (text[i + 1] !== '\n') word = (word || '') + (text[i + 1] || '');
      i += 1;
    } else if (quote !== "'" && (ch === '`' || (/[$<>]/.test(ch) && (ch === '$' || !quote) && text[i + 1] === '('))) {
      // A nested command: look inside it on its own, and keep a mark that cannot be read as a target.
      const close = ch === '`' ? text.indexOf('`', i + 1) : closingParen(text, i + 1);
      const end = close === -1 ? text.length : close;
      nested.push(text.slice(i + (ch === '`' ? 1 : 2), end));
      word = `${word || ''}$()`;
      i = end;
    } else if (quote) {
      if (ch === quote) quote = null;
      else word += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      word = word || '';
    } else if (ch === '#' && word === null) {
      const end = text.indexOf('\n', i);
      i = end === -1 ? text.length : end - 1;
    } else if (ch === '<' || ch === '>' || (ch === '&' && text[i + 1] === '>')) {
      // "2>&1", "&>file" and the like stay inside the command: words after them are arguments too.
      if (/(?:^|[\s;|&()])\d+$/.test(text.slice(0, i))) word = null; // the 2 of "2>"
      push();
      i += text.slice(i).match(/^(?:&>>?|<<<|<<-?|<>|<&|>>|>\||>&|<|>)/)[0].length - 1;
      redirected = true;
    } else if (';|&\n(){}'.includes(ch) && !(ch === '{' && text[i - 1] === '$') && !(ch === '}' && /\$\{\w*$/.test(word || ''))) {
      next();
    } else if (/\s/.test(ch)) push();
    else word = (word || '') + ch;
  }
  push();
  return [...commands.filter((words) => words.length), ...nested.flatMap(splitCommands)];
}

/** Where the parenthesis at this place closes. Those in quotes, in comments or after a backslash do not count. */
function closingParen(text, open) {
  let depth = 0;
  let quote = null;
  let wordStart = true; // a "#" begins a comment only here
  for (let i = open; i < text.length; i += 1) {
    const first = wordStart;
    if (text[i] === '\\' && text[i + 1] === '\n' && quote !== "'") { i += 1; continue; } // one long line
    wordStart = !quote && /[\s;|&()<>]/.test(text[i]);
    if (text[i] === '#' && first && !quote) {
      const end = text.indexOf('\n', i);
      if (end === -1) return -1;
      i = end;
      wordStart = true;
    } else if (text[i] === '\\' && quote !== "'") i += 1;
    else if (quote !== "'" && text[i] === '$' && text[i + 1] === '(') {
      const end = closingParen(text, i + 1); // its quotes are its own, also inside "..."
      if (end === -1) return -1;
      i = end;
    } else if (quote) { if (text[i] === quote) quote = null; }
    else if (text[i] === '"' || text[i] === "'") quote = text[i];
    else if (text[i] === '(') depth += 1;
    else if (text[i] === ')') { depth -= 1; if (depth === 0) return i; }
  }
  return -1;
}

/** Fill in variables that the same command sets, and a few that are only ever paths. */
function expand(word, variables) {
  return word.replace(/\$(?:\{(\w+)\}|(\w+))/g, (all, a, b) => (variables[a || b] !== undefined ? variables[a || b] : all));
}

/** The host of a target that is a URL, or the target itself. */
function hostOf(target) {
  const url = target.match(URL_HOST);
  return (url ? url[1].replace(/^\[|\]$/g, '') : target).replace(/\.$/, ''); // "example.com." is example.com
}

/** A word as a target: a URL, an address, a range or a name. Null when it is none of them. */
function asTarget(word, { positional }) {
  if (URL_HOST.test(word)) return word;
  let host = word.replace(/^.*@(?=[^@]+$)/, ''); // user:password@host
  if (toRange(host)) return host;
  const slash = host.indexOf('/');
  // "example.com/login" is a URL without its scheme. "example.com/24" is a range, and is refused below.
  if (slash > 0 && !/^\/\d{1,3}$/.test(host.slice(slash))) {
    const name = host.slice(0, slash).replace(/:\d+$/, '');
    if (toRange(name) || (HOSTNAME.test(name) && !FILE_LIKE.test(host))) return `http://${host}`;
  }
  host = host.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1').replace(/^([^:]+):\d+$/, '$1');
  if (toRange(host) || host.toLowerCase() === 'localhost') return host;
  host = host.replace(/\.$/, '');
  if (!HOSTNAME.test(host)) return null;
  // "scan.txt" is a file, but "scanme.sh" as the target of a scanner is a host.
  if (FILE_LIKE.test(host) && (!positional || fs.existsSync(host))) return null;
  return host;
}

function readList(file) {
  const lines = fs.readFileSync(path.resolve(file.replace(/^~(?=\/|$)/, os.homedir())), 'utf-8').split(/\s+/).filter(Boolean);
  return lines.map((line) => asTarget(line, { positional: true }) || line);
}

/** The same arguments with joined short flags written one by one. */
function separate(args, takesValue) {
  const result = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!/^-[a-z]/i.test(arg)) {
      result.push(arg);
      if (arg.startsWith('--') && takesValue(arg) && i + 1 < args.length) result.push(args[i += 1]);
      continue;
    }
    for (let at = 1; at < arg.length; at += 1) {
      const flag = `-${arg[at]}`;
      result.push(flag);
      if (takesValue(flag)) {
        if (at + 1 < arg.length) result.push(arg.slice(at + 1));
        else if (i + 1 < args.length) result.push(args[i += 1]);
        break;
      }
    }
  }
  return result;
}

function inspect(tool, words) {
  const call = { tool, everyday: EVERYDAY.includes(tool), interactive: INTERACTIVE.includes(tool), informational: false, targets: [], unreadable: null };
  const valueFlags = new Set(VALUE_FLAGS[tool]);
  const listFlags = LIST_FLAGS[tool] || [];
  const hidden = HIDDEN_TARGET_FLAGS[tool] || {};
  const args = JOINS_FLAGS.has(tool) ? separate(words, (flag) => valueFlags.has(flag) || listFlags.includes(flag)) : words;
  // Every loose word is an address or a URL for these tools, so none of them may be passed over.
  const allTargets = ADDRESS_SCANNERS.has(tool) || call.everyday;
  const labels = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    const [flag, inline] = arg.startsWith('-') && arg.includes('=') ? [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)] : [arg, undefined];
    if (hidden[flag]) {
      call.unreadable = `${flag} ${hidden[flag]}`;
    } else if (listFlags.some((name) => flag === name || (name.length === 3 && tool === 'nmap' && arg.startsWith(name)))) {
      const file = inline !== undefined ? inline : (arg.length > flag.length || (tool === 'nmap' && arg.length > 3) ? arg.slice(3) : args[i += 1]);
      try {
        const listed = readList(file || '');
        if (listed.length === 0) throw new Error('empty');
        call.targets.push(...listed);
      } catch {
        call.unreadable = `the target list ${file || ''} cannot be read`;
      }
    } else if ((NUMBER_FLAGS[tool] || []).includes(flag)) {
      if (inline === undefined && /^\d+$/.test(args[i + 1] || '')) i += 1;
    } else if (valueFlags.has(flag)) {
      if (inline === undefined) i += 1;
    } else if (!arg.startsWith('-') || inline !== undefined) {
      const value = inline !== undefined ? inline : arg;
      if (/\$|`/.test(value)) { call.unreadable = `${value} is only known when the command runs`; continue; }
      const positional = inline === undefined;
      const pieces = toRange(value) || URL_HOST.test(value) ? [value] : value.split(',');
      for (const piece of pieces.filter(Boolean)) {
        const target = asTarget(piece, { positional });
        if (target) call.targets.push(target);
        else if (positional && LABEL.test(piece)) labels.push(piece);
        else if (allTargets && (positional || /^[^/]+\.[^/]+\/\d{1,3}$/.test(piece))) {
          call.unreadable = `${piece} is not a target that can be checked`;
        }
      }
    }
  }
  call.informational = LOCAL_ONLY.includes(tool)
    || (call.targets.length === 0 && !call.unreadable && words.some((arg) => INFO_FLAGS.has(arg)))
    || (['nc', 'ncat', 'netcat'].includes(tool) && words.some((arg) => /^-[a-z]*l/i.test(arg)) && call.targets.length === 0);
  // Short names such as SRV-WEB01 are hosts too. Other tools also take words such as "dir" or "smb",
  // so there they count only when nothing better was found.
  if (!call.informational && (allTargets || (call.targets.length === 0 && !call.unreadable))) call.targets.push(...labels);
  return call;
}

/** Every security tool that this command would run. */
function findToolCalls(text, depth = 0) {
  if (depth > 4 || !text) return [];
  const variables = { HOME: '/home', PWD: '.', TMPDIR: '/tmp', USER: 'user' };
  const calls = [];
  for (const raw of splitCommands(text)) {
    const words = raw.map((word) => expand(word, variables));
    while (words.length && /^\w+=/.test(words[0])) {
      const [name, ...value] = words.shift().split('=');
      variables[name] = value.join('=');
    }
    if (words.length === 0) continue;
    const leader = path.basename(words[0]);
    if (MENTIONS.has(leader) || (leader === 'docker' && ['pull', 'build', 'images'].includes(words[1]))) continue;
    const at = words.findIndex((word) => TOOLS.has(path.basename(word).toLowerCase()));
    if (at !== -1 && !(leader === 'command' && /^-[vV]$/.test(words[1] || ''))) {
      const call = inspect(path.basename(words[at]).toLowerCase(), words.slice(at + 1));
      if (words.slice(0, at).some((word) => path.basename(word) === 'xargs')) call.unreadable = 'xargs takes its targets from another command';
      calls.push(call);
    }
    // bash -c "nmap ..." and similar: the tool is inside one word.
    // For other programs the word may be plain text or code, so only a readable target counts.
    for (const word of words) {
      if (/\s/.test(word)) {
        calls.push(...findToolCalls(word, depth + 1).filter((call) => (
          RUNS_TEXT.has(leader) || call.targets.some((target) => !call.everyday || !LABEL.test(target))
        )));
      }
    }
  }
  return calls;
}

module.exports = { findToolCalls, hostOf, splitCommands };
