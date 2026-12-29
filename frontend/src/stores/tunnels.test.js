import test from 'node:test';
import assert from 'node:assert/strict';
import { get } from 'svelte/store';
import { refreshTunnels, selectedTunnel, tunnelConfigRevision, tunnels } from './tunnels.js';

test('an unchanged summary can still have new routes, while status alone does not invalidate detail', async () => {
  const initial = get(tunnelConfigRevision);
  const profile = { name: 'office', is_connected: false };
  selectedTunnel.set(profile);
  selectedTunnel.set({ ...profile, is_connected: true });
  assert.equal(get(tunnelConfigRevision), initial);
  await refreshTunnels({ ListTunnels: async () => [{ ...profile }] });
  assert.equal(get(tunnelConfigRevision), initial + 1);
  assert.deepEqual(get(selectedTunnel), profile);
});

test('a slow list response cannot undo deletion or restore an obsolete selection', async () => {
  const profile = { name: 'office' };
  selectedTunnel.set(profile);
  let finish;
  const stale = refreshTunnels({ ListTunnels: () => new Promise((resolve) => { finish = resolve; }) });
  await refreshTunnels({ ListTunnels: async () => [] });
  finish([profile]);
  await stale;
  assert.deepEqual(get(tunnels), []);
  assert.equal(get(selectedTunnel), null);
});
