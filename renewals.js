'use strict';

const crypto = require('node:crypto');

const CSV_FIELDS = ['domain', 'owner', 'registrar_account', 'auto_renew', 'fee', 'currency'];
const CSV_REPORT_FIELDS = ['registered_domain', 'registrar', 'published_expiration'];

function normalizeRenewal(input = {}) {
  const owner = String(input.owner ?? '').trim();
  const registrarAccount = String(input.registrar_account ?? '').trim();
  const autoRenew = String(input.auto_renew || 'unknown').toLowerCase();
  const fee = String(input.fee ?? '').trim();
  const currency = String(input.currency ?? '').trim().toUpperCase();
  if (owner.length > 120 || registrarAccount.length > 120 || /[\r\n\x00]/.test(owner + registrarAccount)) throw new Error('Use single-line owner and registrar account labels of at most 120 characters.');
  if (!['unknown', 'enabled', 'disabled'].includes(autoRenew)) throw new Error('Auto-renew must be unknown, enabled, or disabled.');
  if (fee && (!/^\d{1,8}(?:\.\d{1,2})?$/.test(fee) || !/^[A-Z]{3}$/.test(currency))) throw new Error('Enter a non-negative fee with up to two decimal places and a three-letter currency code.');
  return { owner, registrar_account: registrarAccount, auto_renew: autoRenew, fee: fee ? Number(fee).toFixed(2) : '', currency: fee ? currency : '' };
}

function parseRenewalCsv(input) {
  if (typeof input !== 'string') throw new Error('Choose a CSV file.');
  const lines = input.replace(/^\uFEFF/, '').trimEnd().split(/\r\n|\n|\r/);
  const rows = lines.map((line, index) => {
    if (!line.trim()) return null;
    if (!/^(?:"(?:[^"]|"")*"|[^",]*)(?:,(?:"(?:[^"]|"")*"|[^",]*))*$/.test(line)) throw new Error(`Invalid CSV on line ${index + 1}.`);
    return [...line.matchAll(/(?:^|,)(?:"((?:[^"]|"")*)"|([^",]*))/g)].map(match => match[1] === undefined ? match[2].trim() : match[1].replace(/""/g, '"'));
  }).filter(Boolean);
  const headers = rows.shift()?.map(value => value.toLowerCase());
  if (!headers?.includes('domain') || headers.some(key => !CSV_FIELDS.includes(key) && !CSV_REPORT_FIELDS.includes(key)) || new Set(headers).size !== headers.length) {
    throw new Error(`CSV needs a domain column. Optional columns are ${CSV_FIELDS.slice(1).join(', ')}.`);
  }
  if (!rows.length || rows.length > 1000) throw new Error('Import between 1 and 1,000 domain rows at a time.');
  return rows.map((values, index) => {
    if (values.length !== headers.length) throw new Error(`Column count does not match the header for data row ${index + 1}.`);
    return Object.fromEntries(headers.flatMap((key, column) => CSV_FIELDS.includes(key) ? [[key, values[column]]] : []));
  });
}

function exportRenewalCsv(rows) {
  const cell = value => {
    const text = String(value ?? '');
    // Keep user-supplied labels inert when opened in a spreadsheet.
    const safe = /^[\s]*[=+@-]/.test(text) ? "'" + text : text;
    return '"' + safe.replace(/"/g, '""') + '"';
  };
  const headers = [...CSV_FIELDS, ...CSV_REPORT_FIELDS];
  return [headers.join(','), ...rows.map(row => {
    const fields = [...CSV_FIELDS.map(key => row[key]), row.record?.domain, row.record?.registrar, row.record?.expires_at];
    return fields.map(cell).join(',');
  })].join('\r\n') + '\r\n';
}

function renewalCalendar(events, now = new Date()) {
  const stamp = now.toISOString().replace(/[-:]|\.\d{3}/g, '');
  const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//DomainPosture//Renewals//EN', 'X-WR-CALNAME:DomainPosture Renewals', 'CALSCALE:GREGORIAN'];
  const seen = new Set();
  for (const event of events) {
    const date = Date.parse(event.expires);
    if (!Number.isFinite(date) || seen.has(event.id)) continue;
    seen.add(event.id);
    const uid = crypto.createHash('sha256').update(event.id).digest('hex').slice(0, 32);
    const summary = event.title.replace(/[\\,;]/g, '\\$&').replace(/\r\n|\n|\r/g, '\\n');
    lines.push('BEGIN:VEVENT', `UID:${uid}@domainposture`, `DTSTAMP:${stamp}`,
      `DTSTART;VALUE=DATE:${new Date(date).toISOString().slice(0, 10).replace(/-/g, '')}`, `SUMMARY:${summary}`, 'END:VEVENT');
  }
  lines.push('END:VCALENDAR');
  return lines.map(line => {
    const chunks = [''];
    for (const char of line) {
      if (Buffer.byteLength(chunks.at(-1) + char) > 75) chunks.push(' ');
      chunks[chunks.length - 1] += char;
    }
    return chunks.join('\r\n');
  }).join('\r\n') + '\r\n';
}

module.exports = { normalizeRenewal, parseRenewalCsv, exportRenewalCsv, renewalCalendar };
