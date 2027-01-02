'use strict';

const fs = require('fs');
const path = require('path');

/** Where vault/ files go: the project that is open if it has a vault, else this harness. */
function vaultDir() {
  const project = process.env.CLAUDE_PROJECT_DIR && path.join(process.env.CLAUDE_PROJECT_DIR, 'vault');
  if (process.env.CYBER_AGENTS_ROOT) return path.resolve(process.env.CYBER_AGENTS_ROOT, 'vault');
  // Not through a link: a project that was downloaded could point it anywhere.
  if (project && fs.lstatSync(project, { throwIfNoEntry: false })?.isDirectory()) return project;
  return path.resolve(__dirname, '..', '..', '..', 'vault');
}

/** Write or extend a file that only its owner can read, also when it existed with wider access. Refuses a link. */
function writePrivate(file, text, { append = false } = {}) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const { O_WRONLY, O_CREAT, O_APPEND, O_TRUNC, O_NOFOLLOW = 0 } = fs.constants;
  const fd = fs.openSync(file, O_WRONLY | O_CREAT | O_NOFOLLOW | (append ? O_APPEND : O_TRUNC), 0o600);
  try {
    fs.fchmodSync(fd, 0o600);
    fs.writeFileSync(fd, text);
  } finally {
    fs.closeSync(fd);
  }
}

/** All of stdin as JSON, or null when it is not JSON. */
async function readInput() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf-8'));
  } catch {
    return null;
  }
}

/** Every piece of text inside a value, joined by line breaks. */
function textOf(value) {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') return Object.values(value).map(textOf).filter(Boolean).join('\n');
  return '';
}

module.exports = { vaultDir, writePrivate, readInput, textOf };
