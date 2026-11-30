'use strict';

const { rdapRegistration } = require('./network-tools');

const DAY = 86400000;
const RETRY_INTERVAL = 60 * 60 * 1000;

function expiryMilestone(expiresAt, now) {
  const remaining = Date.parse(expiresAt) - now;
  if (!Number.isFinite(remaining)) return null;
  if (remaining <= 0) return 0;
  return [7, 14, 30].find(days => remaining <= days * DAY) ?? null;
}

async function checkRegistrations(domains, cache, options = {}) {
  const { lookup = rdapRegistration, send, forceDomain, timeoutMs, now = Date.now() } = options;
  const due = domains.filter(domain => {
    const previous = cache[domain];
    const interval = (previous?.error || previous?.retry_alert) ? RETRY_INTERVAL : DAY;
    return domain === forceDomain || now - (Date.parse(previous?.attempted_at) || 0) >= interval;
  }).sort((a, b) => (Date.parse(cache[a]?.attempted_at) || 0) - (Date.parse(cache[b]?.attempted_at) || 0));

  // Bound the work added to a refresh and give previously unchecked domains priority.
  for (let offset = 0; offset < Math.min(due.length, 12); offset += 3) {
    await Promise.all(due.slice(offset, offset + 3).map(async domain => {
      const previous = cache[domain];
      const attemptedAt = new Date(now).toISOString();
      let result;
      try {
        result = await lookup(domain, { timeout_ms: timeoutMs });
      } catch (_) {
        result = { summary: 'RDAP lookup unavailable' };
      }
      if (result.status !== 'healthy') {
        cache[domain] = { ...previous, attempted_at: attemptedAt, error: result.summary };
        return;
      }

      const { domain: registeredDomain, expires_at, registrar, statuses, nameservers, source } = result;
      const record = { domain: registeredDomain, expires_at, registrar, statuses, nameservers, source, checked_at: attemptedAt };
      const holds = (statuses || []).map(status => String(status).toLowerCase().replace(/\s/g, ''))
        .filter(status => /^(client|server)hold$/.test(status)).sort();
      const milestone = expiryMilestone(expires_at, now);
      const baseline = previous?.baseline;
      const sameRegistration = baseline?.domain === registeredDomain;
      const nextBaseline = {
        domain: registeredDomain,
        expires_at: expires_at || (sameRegistration ? baseline.expires_at : null),
        milestone: expires_at || !sameRegistration ? milestone : baseline.milestone,
        registrar: registrar || (sameRegistration ? baseline.registrar : null),
        holds
      };
      const changes = [];
      if (milestone !== null && (!sameRegistration || expires_at !== baseline.expires_at || baseline.milestone === null || milestone < baseline.milestone)) {
        changes.push(milestone === 0 ? 'The published registration expiration has passed.' : `Registration expires within ${milestone} days.`);
      }
      if (sameRegistration && baseline.registrar && registrar && baseline.registrar !== registrar) {
        changes.push(`Registrar changed from ${baseline.registrar} to ${registrar}.`);
      }
      if (holds.some(hold => !sameRegistration || !baseline.holds.includes(hold))) {
        changes.push(`Registry hold reported: ${holds.join(', ')}.`);
      }

      const message = ['**DomainPosture: Domain Registration**', `Domain: ${registeredDomain}`, ...changes];
      if (expires_at) message.push(`Published expiration: ${expires_at}`);
      const delivered = !changes.length || !send || await send(message.join('\n'));
      cache[domain] = { attempted_at: attemptedAt, record, baseline: delivered ? nextBaseline : baseline, ...(delivered ? {} : { retry_alert: true }) };
    }));
  }
}

module.exports = { checkRegistrations, expiryMilestone };
