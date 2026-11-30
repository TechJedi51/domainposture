'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { checkRegistrations, expiryMilestone } = require('../registration-monitor');

const now = Date.parse('2026-11-30T12:00:00Z');
const hour = 3600000;
const domain = 'www.example.com';
const expires = new Date(now + 14 * 24 * hour).toISOString();

test('expiration boundaries include the published timestamp and ignore missing data', () => {
  assert.equal(expiryMilestone(expires, now), 14);
  assert.equal(expiryMilestone(expires, Date.parse(expires)), 0);
  assert.equal(expiryMilestone(null, now), null);
});

test('registration checks retain the last result and retry failed Discord alerts', async () => {
  const cache = {};
  const messages = [];
  let calls = 0;
  let deliver = false;
  let response = { status: 'healthy', domain: 'example.com', expires_at: expires, registrar: 'First registrar', statuses: [] };
  const options = {
    now,
    lookup: async () => { calls++; return response; },
    send: async message => { messages.push(message); return deliver; }
  };
  await checkRegistrations([domain], cache, options);
  assert.match(messages[0], /example\.com.*\nRegistration expires within 14 days/);
  await checkRegistrations([domain], cache, { ...options, now: now + hour - 1 });
  assert.equal(calls, 1);

  deliver = true;
  await checkRegistrations([domain], cache, { ...options, now: now + hour });
  assert.equal(messages.length, 2);
  await checkRegistrations([domain], cache, { ...options, now: now + 2 * hour, forceDomain: domain });
  assert.equal(messages.length, 2);

  response = { ...response, registrar: 'Second registrar', statuses: ['client hold'] };
  await checkRegistrations([domain], cache, { ...options, now: now + 3 * hour, forceDomain: domain });
  assert.match(messages[2], /Registrar changed from First registrar to Second registrar/);
  assert.match(messages[2], /Registry hold reported/);

  response = { status: 'info', summary: 'RDAP unavailable' };
  await checkRegistrations([domain], cache, { ...options, now: now + 4 * hour, forceDomain: domain });
  assert.equal(cache[domain].error, 'RDAP unavailable');
  assert.equal(cache[domain].record.registrar, 'Second registrar');
  assert.equal(messages.length, 3);
});
