'use strict';

/** IPv4 and IPv6 ranges as { family, first, last }, so that whole ranges can be compared. */

const net = require('net');

function toNumber(ip) {
  if (net.isIPv4(ip)) return ip.split('.').reduce((sum, octet) => (sum << 8n) + BigInt(octet), 0n);
  const mapped = ip.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/); // ::ffff:10.0.0.1
  const full = mapped
    ? mapped[1] + [toNumber(mapped[2]) >> 16n, toNumber(mapped[2]) & 0xffffn].map((n) => n.toString(16)).join(':')
    : ip;
  const [left, right] = full.split('::').map((part) => (part ? part.split(':') : []));
  const groups = right ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
  return groups.reduce((sum, group) => (sum << 16n) + BigInt(parseInt(group, 16)), 0n);
}

/** nmap's octet lists: 10.0.0.1-254, 10.0.0.*, 10.0.0.1,5. Returns the smallest range that holds them all. */
function octetRange(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const first = [];
  const last = [];
  for (const part of parts) {
    const numbers = [];
    for (const piece of part.split(',')) {
      const match = piece === '*' ? [null, '0', '255'] : piece.match(/^(\d{1,3})?(?:(-)(\d{1,3})?)?$/);
      if (!match || piece === '') return null;
      if (piece === '*') numbers.push(0, 255);
      else {
        const low = match[1] === undefined ? 0 : Number(match[1]);
        const high = match[2] ? (match[3] === undefined ? 255 : Number(match[3])) : low;
        numbers.push(low, high);
      }
    }
    if (numbers.some((n) => n > 255)) return null;
    first.push(Math.min(...numbers));
    last.push(Math.max(...numbers));
  }
  return { family: 4, first: toNumber(first.join('.')), last: toNumber(last.join('.')) };
}

/** The addresses that a target covers, or null when it is not an address. */
function toRange(target) {
  const [address, prefixText, extra] = String(target).replace(/^\[|\]$/g, '').split('/');
  const family = net.isIP(address);
  if (!family) {
    if (prefixText !== undefined) return null;
    const full = address.match(/^([\d.]+)-([\d.]+)$/); // masscan: 10.0.0.1-10.0.0.9
    if (full && net.isIPv4(full[1]) && net.isIPv4(full[2])) {
      const ends = [toNumber(full[1]), toNumber(full[2])];
      return ends[0] <= ends[1] ? { family: 4, first: ends[0], last: ends[1] } : null;
    }
    return octetRange(address);
  }
  const bits = family === 4 ? 32 : 128;
  const prefix = prefixText === undefined ? bits : Number(prefixText);
  if (extra !== undefined || prefixText === '' || !Number.isInteger(prefix) || prefix < 0 || prefix > bits) return null;
  const size = 1n << BigInt(bits - prefix);
  const first = (toNumber(address) / size) * size;
  return { family, first, last: first + size - 1n };
}

/** Whether the range is completely inside one of the listed ranges, or overlaps any of them. */
function inRanges(range, list, mode) {
  return (list || []).map(toRange).filter((r) => r && r.family === range.family).some((r) => (
    mode === 'overlaps' ? range.first <= r.last && range.last >= r.first : range.first >= r.first && range.last <= r.last
  ));
}

const LOOPBACK = ['127.0.0.0/8', '::1/128'];

function isLoopback(target) {
  const range = toRange(target);
  return range ? inRanges(range, LOOPBACK, 'inside') : String(target).toLowerCase() === 'localhost';
}

module.exports = { toRange, inRanges, isLoopback };
