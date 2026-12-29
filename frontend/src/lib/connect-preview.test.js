import test from 'node:test';
import assert from 'node:assert/strict';
import { connectPreview, previewInputs } from './connect-preview.js';

const cfg = (dns, allowed, table) => ({
  interface: { dns, table },
  peers: [{ allowed_ips: allowed }],
});
const keys = (lines) => lines.map((l) => l.key);

test('no detail yields no lines', () => {
  assert.deepEqual(connectPreview(null, []), []);
});

test('global DNS mentions all services on macOS', () => {
  const d = cfg(['10.66.66.1'], ['10.66.66.0/24']);
  const mac = connectPreview(d, [], { platform: 'MacIntel' });
  assert.equal(mac[0].key, 'preview.dns_global_mac');
  assert.deepEqual(mac[0].params, { servers: '10.66.66.1' });
  assert.equal(connectPreview(d, [], { platform: 'Win32' })[0].key, 'preview.dns_global');
});

test('split DNS names the resolver and the ~domains', () => {
  const l = connectPreview(cfg(['10.66.66.1', '~corp.example'], ['10.66.66.0/24']), [], { splitSupported: true });
  assert.equal(l[0].key, 'preview.dns_split');
  assert.deepEqual(l[0].params, { servers: '10.66.66.1', domains: '~corp.example' });
  assert.equal(l[0].tone, 'info');
});

test('split DNS unsupported is an error: connecting fails', () => {
  const l = connectPreview(cfg(['10.66.66.1', '~corp.example'], ['10.66.66.0/24']), [], { splitSupported: false });
  assert.equal(l[0].key, 'preview.dns_split_unsupported');
  assert.equal(l[0].tone, 'error');
  // Plain global DNS is unaffected by split support.
  assert.equal(connectPreview(cfg(['1.1.1.1'], []), [], { splitSupported: false })[0].key, 'preview.dns_global');
});

test('search-only and empty DNS', () => {
  assert.deepEqual(connectPreview(cfg(['corp.example'], []), [])[0],
    { key: 'preview.dns_search', params: { domains: 'corp.example' }, tone: 'info' });
  assert.equal(connectPreview(cfg([], []), [])[0].key, 'preview.dns_none');
});

test('search-only DNS is a no-op on Windows, which ignores search domains', () => {
  const d = cfg(['corp.example'], []);
  assert.equal(connectPreview(d, [], { platform: 'Win32' })[0].key, 'preview.dns_none');
  assert.equal(connectPreview(d, [], { platform: 'MacIntel' })[0].key, 'preview.dns_search');
  assert.equal(connectPreview(d, [], { platform: 'Linux x86_64' })[0].key, 'preview.dns_search');
});

test('routes: full tunnel, split list', () => {
  assert.ok(keys(connectPreview(cfg([], ['0.0.0.0/0', '::/0']), [])).includes('preview.routes_full'));
  assert.ok(keys(connectPreview(cfg([], ['0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1']), [])).includes('preview.routes_full'));
  const split = connectPreview(cfg([], ['10.0.0.0/8', '172.16.0.0/12']), []).find((l) => l.key === 'preview.routes_split');
  assert.equal(split.params.ranges, '10.0.0.0/8, 172.16.0.0/12');
});

test('LAN overlap is a warning, and the range is still listed as routed', () => {
  const l = connectPreview(cfg([], ['10.66.66.0/24', '192.168.50.0/24']),
    [{ range: '192.168.50.0/24', network: '192.168.50.0/24' }]);
  const split = l.find((x) => x.key === 'preview.routes_split');
  assert.equal(split.params.ranges, '10.66.66.0/24, 192.168.50.0/24');
  const warn = l.find((x) => x.key === 'preview.routes_overlap');
  assert.equal(warn.tone, 'warn');
  assert.deepEqual(warn.params, { range: '192.168.50.0/24', network: '192.168.50.0/24' });
  assert.ok(!keys(l).some((k) => k.includes('skipped')));
});

test('Table=off installs no routes and shows no overlap warning', () => {
  const l = connectPreview(cfg(['1.1.1.1'], ['0.0.0.0/0'], 'Off'), [{ range: '192.168.50.0/24', network: 'x' }]);
  assert.deepEqual(keys(l), ['preview.dns_global', 'preview.routes_none']);
});

test('a single address family never hides the other family’s more specific ranges', () => {
  for (const [family, defaults, other] of [
    ['IPv4', ['0.0.0.0/0'], 'fd00::/64'],
    ['IPv4', ['0.0.0.0/1', '128.0.0.0/1'], 'fd00::/64'],
    ['IPv6', ['::/0'], '10.0.0.0/8'],
    ['IPv6', ['::/1', '8000::/1'], '10.0.0.0/8'],
  ]) {
    const detail = cfg([], defaults);
    detail.peers.push({ allowed_ips: [other, other] });
    const result = connectPreview(detail, [], { platform: 'MacIntel' });
    assert.deepEqual(keys(result), ['preview.dns_none', 'preview.routes_family', 'preview.routes_split']);
    assert.deepEqual(result[1].params, { family });
    assert.deepEqual(result[2].params, { ranges: other });
  }
});

test('Linux and Windows try both defaults for a /0, but not for split /1 routes', () => {
  for (const platform of ['Linux x86_64', 'Win32']) {
    const lines = (ips) => keys(connectPreview(cfg([], ips), [], { platform }));
    for (const cidr of ['0.0.0.0/0', '::/0']) {
      assert.ok(lines([cidr]).includes('preview.routes_both_attempted'));
    }
    assert.ok(!lines(['::/1', '8000::/1']).includes('preview.routes_both_attempted'));
    assert.ok(!lines(['0.0.0.0/0', '::/0']).includes('preview.routes_both_attempted'));
  }
});

test('search domains accompany routing-only domains and global servers', () => {
  const split = cfg(['10.0.0.1', '~corp.example', 'office.example'], []);
  for (const platform of ['MacIntel', 'Linux']) {
    const [line] = connectPreview(split, [], { platform, splitSupported: true });
    assert.equal(line.params.domains, '~corp.example, office.example');
    assert.equal(line.key, platform === 'Linux' ? 'preview.dns_split_linux' : 'preview.dns_split');
  }
  const global = cfg(['10.0.0.1', 'office.example'], []);
  assert.deepEqual(keys(connectPreview(global, [])), ['preview.dns_global', 'preview.dns_search']);
  assert.deepEqual(keys(connectPreview(global, [], { platform: 'Win32' })), ['preview.dns_global']);
});

test('independent lookup failures preserve the other result and report unknowns', async () => {
  const detail = cfg(['10.0.0.1', '~corp.example'], ['10.0.0.0/8']);
  const fail = () => { throw new Error('lookup failed'); };
  const unsupported = await previewInputs({ GetLANOverlaps: fail, SplitDNSSupported: async () => false }, detail);
  const lines = connectPreview(detail, unsupported.overlaps, unsupported);
  assert.deepEqual(keys(lines), ['preview.dns_split_unsupported', 'preview.routes_split', 'preview.routes_unknown']);
  assert.equal(lines[0].tone, 'error');
  const overlap = { range: '10.0.0.0/8', network: '10.1.1.0/24' };
  const unknown = await previewInputs({
    GetLANOverlaps: async () => [overlap],
    SplitDNSSupported: async () => fail(),
  }, detail);
  assert.deepEqual(keys(connectPreview(detail, unknown.overlaps, unknown)),
    ['preview.dns_split_unknown', 'preview.routes_split', 'preview.routes_overlap']);
});

test('only check the displayed ranges and skip unneeded lookups', async () => {
  const calls = [];
  const service = {
    GetLANOverlaps: async (ranges) => { calls.push(ranges); return []; },
    SplitDNSSupported: async () => { calls.push('dns'); return true; },
  };
  await previewInputs(service, cfg([], ['192.168.0.0/24'], ' off '));
  assert.deepEqual(calls, []);
  const detail = cfg([], [' 192.168.0.0/24 ']);
  detail.peers.push({ allowed_ips: ['::/0'] });
  await previewInputs(service, detail);
  assert.deepEqual(calls, [['192.168.0.0/24', '::/0']]);
});
