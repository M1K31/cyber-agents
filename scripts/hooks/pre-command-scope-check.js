#!/usr/bin/env node
// ===========================================================================
// pre-command-scope-check.js
// ---------------------------------------------------------------------------
// Claude Code PreToolUse Hook — Scope Validator
//
// Refuses security tools (nmap, masscan, nuclei, nc, ...) aimed at anything
// outside authorized_scope.json. A target that cannot be read from the command
// is refused too, because nobody can tell whether it is in scope.
//
// curl and wget are everyday tools as well. They are checked only while an
// engagement is active, and never towards an excluded target.
//
// Answers on stdout only to refuse a command or to ask the operator; silence
// means that the normal permission rules apply. Exit code 2 blocks as well, and
// is used when the check itself fails.
//
// Integration:
//   hooks/hooks.json (plugin) or .claude/settings.json (cyber-harness install).
//
// References:
//   - rules/safe-harbor.md (scope enforcement)
//   - rules/opsec.md (scan noise classification)
// ===========================================================================

'use strict';

const fs = require('fs');
const path = require('path');
const { toRange, inRanges, isLoopback } = require('./lib/ip-ranges');
const { findToolCalls, hostOf } = require('./lib/command-parser');

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/** The project's own scope file wins over the sample that ships with the plugin. */
const SCOPE_FILE = [
  process.env.CLAUDE_PROJECT_DIR && path.join(process.env.CLAUDE_PROJECT_DIR, 'scripts', 'authorized_scope.json'),
  path.resolve(__dirname, '..', 'authorized_scope.json'),
].find((file) => file && fs.existsSync(file));

// ---------------------------------------------------------------------------
// Scope Loading
// ---------------------------------------------------------------------------

/** The parsed scope, or null when there is none that can be read. */
function loadScope() {
  try {
    const scope = JSON.parse(fs.readFileSync(SCOPE_FILE, 'utf-8'));
    return scope && scope.authorized_targets ? scope : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Domain Matching
// ---------------------------------------------------------------------------

/**
 * Checks if a domain matches any pattern in the authorized list.
 * Supports wildcard patterns like "*.target.example.com".
 * @param {string} domain - Domain to check
 * @param {string[]} patterns - Array of domain patterns
 * @returns {boolean}
 */
function domainMatchesAny(domain, patterns) {
  const lowerDomain = domain.toLowerCase();
  for (const pattern of patterns) {
    const lowerPattern = pattern.toLowerCase();
    if (lowerPattern.startsWith('*.')) {
      // Wildcard: *.target.example.com matches sub.target.example.com
      const suffix = lowerPattern.slice(1); // ".target.example.com"
      if (lowerDomain.endsWith(suffix) || lowerDomain === lowerPattern.slice(2)) {
        return true;
      }
    } else if (lowerDomain === lowerPattern) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Engagement Window Validation
// ---------------------------------------------------------------------------

/**
 * Checks whether the current time is within the engagement window.
 * @param {object} engagement - Engagement config from scope file
 * @returns {{ valid: boolean, reason?: string }}
 */
function checkEngagementWindow(engagement) {
  if (!engagement || !engagement.start_date || !engagement.end_date) {
    return { valid: true }; // No window restriction
  }

  const now = new Date();
  const start = new Date(engagement.start_date);
  const end = new Date(engagement.end_date);

  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
    return { valid: false, reason: 'Engagement dates cannot be read.' };
  }

  if (now < start) {
    return {
      valid: false,
      reason: `Engagement has not started yet. Start date: ${engagement.start_date}`,
    };
  }
  if (now > end) {
    return {
      valid: false,
      reason: `Engagement has expired. End date: ${engagement.end_date}`,
    };
  }

  return { valid: true };
}

/**
 * Checks whether the current time falls within permitted testing hours.
 * @param {object} testingHours - Testing hours config from scope file
 * @returns {{ valid: boolean, reason?: string }}
 */
function checkTestingHours(testingHours) {
  if (!testingHours || !testingHours.enabled) {
    return { valid: true }; // No hour restriction
  }

  const now = new Date();
  const currentHour = now.getUTCHours();
  const { start_hour, end_hour } = testingHours;

  let inWindow;
  if (start_hour < end_hour) {
    // e.g., 09-17 (daytime)
    inWindow = currentHour >= start_hour && currentHour < end_hour;
  } else {
    // e.g., 22-06 (overnight)
    inWindow = currentHour >= start_hour || currentHour < end_hour;
  }

  if (!inWindow) {
    return {
      valid: false,
      reason: `Testing is restricted to ${start_hour}:00–${end_hour}:00 UTC. Current: ${currentHour}:00 UTC.`,
    };
  }

  return { valid: true };
}

// ---------------------------------------------------------------------------
// Main Scope Validation
// ---------------------------------------------------------------------------

/**
 * Whether a URL starts with an authorized prefix such as "https://app.example.com/reports/*".
 * Null when no prefix names its host: the lists of domains, hosts and ranges decide then.
 */
function urlAllowed(text, prefixes) {
  const parse = (value) => { try { return new URL(value); } catch { return null; } };
  const host = hostOf(text);
  const rules = (prefixes || []).map((prefix) => parse(String(prefix).replace(/\*$/, ''))).filter((rule) => (
    rule && domainMatchesAny(host, [rule.hostname.replace(/^\[|\]$/g, '')])
  ));
  if (rules.length === 0) return null;
  const url = parse(text);
  return Boolean(url) && rules.some((rule) => {
    if (rule.protocol !== url.protocol || rule.port !== url.port) return false;
    if (rule.pathname === '/') return true;
    // The tool or the server may read these as another path than the one that is compared here.
    const [, rawPath] = text.match(/^[^:]+:\/\/[^/?#]*([^?#]*)/);
    if (/[{}[\]\\]|%2f|%5c|%25/i.test(rawPath)) return false;
    const folder = rule.pathname.endsWith('/') ? rule.pathname : `${rule.pathname}/`;
    return url.pathname === rule.pathname || url.pathname.startsWith(folder);
  });
}

/** Why this target is out of scope, or null when it is allowed. */
function violation(text, scope) {
  const target = hostOf(text);
  if (isLoopback(target)) return null;
  const allowed = scope.authorized_targets;
  const excluded = scope.excluded_targets || {};
  const range = toRange(target);

  const url = target === text ? null : urlAllowed(text, allowed.urls);
  const outside = `${text} does not start with an authorized URL`;

  if (range) {
    const broken = (excluded.ip_ranges || []).find((entry) => !toRange(entry));
    if (broken !== undefined) return `excluded_targets.ip_ranges has an entry that cannot be read: ${broken}`;
    if (inRanges(range, excluded.ip_ranges, 'overlaps')) return `${target} includes an address that is EXPLICITLY EXCLUDED`;
    if (url !== null) return url ? null : outside;
    return inRanges(range, allowed.ip_ranges, 'inside') ? null : `${target} is not inside an authorized IP range`;
  }

  const isHost = (names) => (names || []).some((name) => name.toLowerCase() === target.toLowerCase());
  if (domainMatchesAny(target, excluded.domains || []) || isHost(excluded.hosts)) return `${target} is EXPLICITLY EXCLUDED`;
  if (url !== null) return url ? null : outside;
  if (domainMatchesAny(target, allowed.domains || []) || isHost(allowed.hosts)) return null;
  return `${target} is not an authorized domain or host`;
}

/** Decide about one command: null to stay silent, or { decision, reason }. */
function check(command) {
  const calls = findToolCalls(command);
  if (calls.length === 0) return null;

  const scope = loadScope();
  const strict = calls.filter((call) => !call.everyday);
  if (!scope) {
    return strict.length ? { decision: 'deny', reason: 'Cannot read authorized_scope.json, so no target is authorized.' } : null;
  }

  const engagement = checkEngagementWindow(scope.engagement);
  const hours = checkTestingHours(scope.testing_hours);
  const active = engagement.valid && hours.valid;
  const problems = [];
  let ask = null;

  for (const call of calls) {
    const remote = call.targets.filter((target) => !isLoopback(hostOf(target)));
    if (call.everyday && !active) {
      problems.push(...remote.map((t) => violation(t, scope)).filter((v) => v && v.includes('EXCLUDED')));
      continue;
    }
    if (call.informational || (call.targets.length > 0 && remote.length === 0 && !call.unreadable)) continue;
    if (!active) {
      problems.push(engagement.valid ? hours.reason : engagement.reason);
      continue;
    }
    problems.push(...remote.map((t) => violation(t, scope)).filter(Boolean));
    if (call.everyday) {
      // Downloads are normal work, so the operator decides instead of a refusal.
      if (call.unreadable) ask = `${call.tool}: ${call.unreadable}. Use it only on authorized targets.`;
      continue;
    }
    if (call.unreadable) problems.push(`${call.tool}: ${call.unreadable}`);
    else if (call.targets.length === 0) {
      if (call.interactive) ask = `${call.tool} takes its targets later. Use it only on authorized targets.`;
      else problems.push(`${call.tool}: no target could be read from the command`);
    }
  }

  if (problems.length > 0) {
    return {
      decision: 'deny',
      reason: [
        'SCOPE VIOLATION: command blocked.',
        `Engagement: ${(scope.engagement && scope.engagement.id) || 'UNKNOWN'}`,
        ...[...new Set(problems)].map((p) => `- ${p}`),
        `Authorized ranges: ${(scope.authorized_targets.ip_ranges || []).join(', ') || 'none'}`,
        `Authorized domains: ${(scope.authorized_targets.domains || []).join(', ') || 'none'}`,
        `Authorized URLs: ${(scope.authorized_targets.urls || []).join(', ') || 'none'}`,
        `Only the operator may change ${SCOPE_FILE}. See rules/safe-harbor.md.`,
      ].join('\n'),
    };
  }
  return ask ? { decision: 'ask', reason: ask } : null;
}

// ---------------------------------------------------------------------------
// Hook Entry Point
// ---------------------------------------------------------------------------

async function main() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const input = JSON.parse(Buffer.concat(chunks).toString('utf-8'));
  const answer = check(String((input.tool_input && input.tool_input.command) || ''));
  if (!answer) return;
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: answer.decision,
      permissionDecisionReason: answer.reason,
    },
  }));
}

main().catch((err) => {
  process.stderr.write(`Scope check failed, so the command was blocked: ${err.message}\n`);
  process.exitCode = 2;
});
