import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseDnsEntries, dnsChip, tryVia, tryFailure, trySummary, diagNoteKey, domainLabel, domainState, domainBadgeKey, resolveHint,
} from './dns-mode.js';

// Echoes key + params so the tests check which i18n key was chosen.
const tr = (key, params) => (params && Object.keys(params).length ? `${key}${JSON.stringify(params)}` : key);

test('parseDnsEntries separates values for the existing detail fields', () => {
  assert.deepEqual(parseDnsEntries(['1.1.1.1', 'fd00::1', '~corp.example', 'search.example']), {
    servers: ['1.1.1.1', 'fd00::1'], match: ['corp.example'], search: ['search.example'],
  });
  assert.deepEqual(parseDnsEntries(undefined), { servers: [], match: [], search: [] });
});

test('dnsChip joins domains, hides none', () => {
  assert.deepEqual(dnsChip(tr, 'split', ['a.example', 'b.example']), {
    mode: 'split',
    text: 'tunnel.dns_chip_split{"domains":"a.example, b.example"}',
    hint: 'tunnel.dns_chip_split_hint',
  });
  assert.equal(dnsChip(tr, 'global').mode, 'global');
  assert.equal(dnsChip(tr, 'search').hint, 'tunnel.dns_chip_search_hint');
  assert.equal(dnsChip(tr, 'none'), null);
  assert.equal(dnsChip(tr, ''), null);
});

test('tryVia and tryFailure', () => {
  assert.equal(tryVia(tr, {}), '');
  assert.equal(tryVia(tr, { resolver: '10.66.66.1' }), 'tools.dns_try_via{"resolver":"10.66.66.1"}');
  assert.equal(tryVia(tr, { resolver: '10.66.66.1', match_domain: 'corp.example' }),
    'tools.dns_try_via_domain{"resolver":"10.66.66.1","domain":"corp.example"}');
  assert.equal(tryVia(tr, { match_domain: 'local' }), 'tools.dns_try_via_domain_only{"domain":"local"}');
  assert.equal(tryFailure(tr, { error_code: 'not_found', not_found: true }), 'tools.dns_try_not_found');
  assert.equal(tryFailure(tr, { error_code: 'timeout', timed_out: true, timeout_ms: 3000 }), 'tools.dns_try_timeout{"seconds":"3"}');
  assert.equal(tryFailure(tr, { timed_out: true, timeout_ms: 2500 }), 'tools.dns_try_timeout{"seconds":"2.5"}');
  assert.equal(tryFailure(tr, { error_code: 'invalid_name' }), 'tools.dns_try_invalid_name');
  // Raw backend English never reaches the UI.
  assert.equal(tryFailure(tr, { error_code: 'lookup_failed', error: 'boom' }), 'tools.dns_try_failed');
  assert.equal(tryFailure(tr, { error: 'boom' }), 'tools.dns_try_failed');
});

test('trySummary', () => {
  assert.equal(trySummary(tr, { addrs: ['10.66.66.20'], resolver: '10.66.66.1', duration_ms: 12.4 }),
    '10.66.66.20 · tools.dns_try_via{"resolver":"10.66.66.1"} · 12 ms');
  assert.equal(trySummary(tr, { addrs: ['127.0.0.1'], duration_ms: 0.2 }), '127.0.0.1 · 0 ms');
});

test('diagNoteKey is platform specific', () => {
  assert.equal(diagNoteKey('MacIntel'), 'tools.dns_leak_dig_note');
  assert.equal(diagNoteKey('Linux x86_64'), 'tools.dns_leak_linux_note');
  assert.equal(diagNoteKey('Win32'), '');
  assert.equal(diagNoteKey(undefined), '');
});

test('domain rows', () => {
  assert.equal(domainLabel({ domain: 'corp.example' }), '~corp.example');
  assert.equal(domainLabel({ domain: 'lan.example', search: true }), 'lan.example');
  assert.equal(domainState({ registered: true, resolver: '10.66.66.1' }), 'ok');
  assert.equal(domainState({ registered: false, resolver: '192.168.50.1' }), 'mismatch');
  assert.equal(domainState({ registered: false }), 'missing');
  assert.equal(domainBadgeKey({ registered: true, resolver: '10.66.66.1' }), 'tools.dns_domain_registered');
  assert.equal(domainBadgeKey({ registered: false, resolver: '192.168.50.1' }), 'tools.dns_domain_mismatch');
  assert.equal(domainBadgeKey({ registered: false }), 'tools.dns_domain_missing');
});

test('resolveHint', () => {
  assert.equal(resolveHint(['corp.example', 'x']), 'nas.corp.example');
  assert.equal(resolveHint([]), '');
  assert.equal(resolveHint(undefined), '');
});
