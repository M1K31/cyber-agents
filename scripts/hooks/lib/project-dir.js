'use strict';

const fs = require('fs');
const path = require('path');

/** Where vault/ files go: the project that is open if it has a vault, else this harness. */
function vaultDir() {
  const project = process.env.CLAUDE_PROJECT_DIR && path.join(process.env.CLAUDE_PROJECT_DIR, 'vault');
  if (process.env.CYBER_AGENTS_ROOT) return path.resolve(process.env.CYBER_AGENTS_ROOT, 'vault');
  if (project && fs.existsSync(project)) return project;
  return path.resolve(__dirname, '..', '..', '..', 'vault');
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

module.exports = { vaultDir, readInput, textOf };
