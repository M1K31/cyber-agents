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

/** Flags whose next word is a file or a setting, not a target. */
const VALUE_FLAGS = new Set([
  '-oN', '-oX', '-oG', '-oA', '-oS', '-o', '-w', '-P', '-L', '-U', '-H', '-p', '-A', '-d', '-X', '-b', '-c', '-e', '-T',
  '--script', '--script-args', '--wordlist', '--output', '--header', '--data', '--data-raw', '--data-binary', '--request',
  '--user-agent', '--cookie', '--ports', '--top-ports', '--max-rate', '--min-rate', '--rate', '--data-length',
  '--exclude', '--version-intensity', '--max-retries', '--host-timeout', '--dns-servers', '--source-port', '-g', '-D', '-S', '-C',
]);

/** Flags whose next word is a file with targets, for each tool that has one. */
const LIST_FLAGS = {
  nmap: ['-iL'], masscan: ['-iL', '--includefile'], nuclei: ['-l', '-list'], naabu: ['-l', '-list'],
  hydra: ['-M'], medusa: ['-H'], sqlmap: ['-m'], wget: ['-i', '--input-file'], curl: ['-K', '--config'],
  zmap: ['-I', '--list-of-ips-file'],
};
/** Ways to name targets that cannot be known in advance. */
const RANDOM_FLAGS = { nmap: ['-iR'] };

const INFO_FLAGS = new Set(['-h', '--help', '-V', '--version', '-version', '--update-templates', '-update-templates', '-ut', '--script-updatedb', '--script-help']);

const HOSTNAME = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/i;
const LABEL = /^[a-z][a-z0-9_-]*$/i;
const FILE_LIKE = /\.(exe|dll|ps1|sh|py|rb|js|json|xml|txt|csv|md|log|conf|cfg|yar|yml|yaml|ini|bat|vbs|jar|zip|gz|tar|bin|raw|pcap|cap|html|nse|lst|dic|key|pem|nmap|gnmap)$/i;

/** Split into simple commands, each a list of words without their quotes. */
function splitCommands(text) {
  const commands = [[]];
  const nested = [];
  let word = null;
  let quote = null;
  const push = () => { if (word !== null) commands[commands.length - 1].push(word); word = null; };
  const next = () => { push(); commands.push([]); };

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\\' && quote !== "'") {
      if (text[i + 1] !== '\n') word = (word || '') + (text[i + 1] || '');
      i += 1;
    } else if (quote !== "'" && (ch === '`' || (ch === '$' && text[i + 1] === '('))) {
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
    } else if (';|&\n(){}'.includes(ch) && !(ch === '{' && text[i - 1] === '$') && !(ch === '}' && /\$\{\w*$/.test(word || ''))) {
      next();
    } else if (/\s/.test(ch)) push();
    else word = (word || '') + ch;
  }
  push();
  return [...commands.filter((words) => words.length), ...nested.flatMap(splitCommands)];
}

function closingParen(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i += 1) {
    if (text[i] === '(') depth += 1;
    else if (text[i] === ')') { depth -= 1; if (depth === 0) return i; }
  }
  return -1;
}

/** Fill in variables that the same command sets, and a few that are only ever paths. */
function expand(word, variables) {
  return word.replace(/\$(?:\{(\w+)\}|(\w+))/g, (all, a, b) => (variables[a || b] !== undefined ? variables[a || b] : all));
}

/** A word as a target: a URL's host, an address, a range or a name. Null when it is none of them. */
function asTarget(word, { positional }) {
  let host = word;
  const url = word.match(/^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@]*@)?(\[[^\]]+\]|[^/?#:]+)/i);
  if (url) host = url[1].replace(/^\[|\]$/g, '');
  else {
    host = host.replace(/^.*@(?=[^@]+$)/, ''); // user:password@host
    if (toRange(host)) return host;
    host = host.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1').replace(/^([^:]+):\d+$/, '$1');
    const beforeSlash = host.split('/')[0];
    if (!toRange(host) && HOSTNAME.test(beforeSlash) && !FILE_LIKE.test(host)) host = beforeSlash;
  }
  if (toRange(host) || host.toLowerCase() === 'localhost') return host;
  if (url) return host;
  if (!HOSTNAME.test(host)) return null;
  // "scan.txt" is a file, but "scanme.sh" as the target of a scanner is a host.
  if (FILE_LIKE.test(host) && (!positional || fs.existsSync(host))) return null;
  return host;
}

function readList(file) {
  const lines = fs.readFileSync(path.resolve(file.replace(/^~(?=\/|$)/, os.homedir())), 'utf-8').split(/\s+/).filter(Boolean);
  return lines.map((line) => asTarget(line, { positional: true }) || line);
}

function inspect(tool, args) {
  const call = { tool, everyday: EVERYDAY.includes(tool), interactive: INTERACTIVE.includes(tool), informational: false, targets: [], unreadable: null };
  const labels = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    const [flag, inline] = arg.startsWith('-') && arg.includes('=') ? [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)] : [arg, undefined];
    if ((RANDOM_FLAGS[tool] || []).includes(flag)) {
      call.unreadable = `${flag} picks random targets`;
    } else if ((LIST_FLAGS[tool] || []).some((name) => flag === name || (name.length === 3 && tool === 'nmap' && arg.startsWith(name)))) {
      const file = inline !== undefined ? inline : (arg.length > flag.length || (tool === 'nmap' && arg.length > 3) ? arg.slice(3) : args[i += 1]);
      try {
        const listed = readList(file || '');
        if (listed.length === 0) throw new Error('empty');
        call.targets.push(...listed);
      } catch {
        call.unreadable = `the target list ${file || ''} cannot be read`;
      }
    } else if (/^\d?[<>]/.test(arg)) {
      if (/^\d?[<>]+$/.test(arg)) i += 1; // a redirection and its file
    } else {
      const value = inline !== undefined ? inline : arg;
      if (arg.startsWith('-') && inline === undefined) {
        if (VALUE_FLAGS.has(arg)) {
          // A value is normally no target, but "-x http://host" style words still count.
          const following = args[i + 1];
          if (following !== undefined && !following.startsWith('-') && !/:\/\//.test(following)) i += 1;
        }
        continue;
      }
      if (/\$|`/.test(value)) { call.unreadable = `${value} is only known when the command runs`; continue; }
      const target = asTarget(value, { positional: inline === undefined && !(args[i - 1] || '').startsWith('-') });
      if (target) call.targets.push(target);
      else if (!arg.startsWith('-') && LABEL.test(value)) labels.push(value);
    }
  }
  call.informational = LOCAL_ONLY.includes(tool)
    || (call.targets.length === 0 && !call.unreadable && args.some((arg) => INFO_FLAGS.has(arg)))
    || (['nc', 'ncat', 'netcat'].includes(tool) && args.some((arg) => /^-[a-z]*l/i.test(arg)) && call.targets.length === 0);
  // Short names such as SRV-WEB01 are hosts too. Look at them only when nothing better was found.
  if (call.targets.length === 0 && !call.informational && !call.unreadable && !call.everyday) call.targets.push(...labels);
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
        calls.push(...findToolCalls(word, depth + 1).filter((call) => RUNS_TEXT.has(leader) || call.targets.length > 0));
      }
    }
  }
  return calls;
}

module.exports = { findToolCalls, splitCommands };
