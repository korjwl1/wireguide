import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ssidPermissionBanner } from './ssidPermission.js';

const blocked = (location_auth) => ({ has_wifi: true, has_permission: false, location_auth });

test('banner is hidden without Wi-Fi, with a readable name, or when authorized', () => {
  assert.equal(ssidPermissionBanner(null).show, false);
  assert.equal(ssidPermissionBanner({ has_wifi: false, has_permission: true, location_auth: 'denied' }).show, false);
  assert.equal(ssidPermissionBanner({ has_wifi: true, has_permission: true, location_auth: 'denied' }).show, false);
  assert.equal(ssidPermissionBanner(blocked('authorized')).show, false);
});

test('banner text follows the Location Services state', () => {
  assert.equal(ssidPermissionBanner(blocked('denied')).descKey, 'wifi_permission.desc_denied');
  assert.equal(ssidPermissionBanner(blocked('restricted')).descKey, 'wifi_permission.desc_restricted');
  assert.equal(ssidPermissionBanner(blocked('not_determined')).descKey, 'wifi_permission.desc_not_determined');
  assert.equal(ssidPermissionBanner(blocked('disabled')).descKey, 'wifi_permission.desc_disabled');
  assert.equal(ssidPermissionBanner(blocked('unknown')).descKey, 'wifi_permission.desc');
  assert.equal(ssidPermissionBanner({ has_wifi: true, has_permission: false }).descKey, 'wifi_permission.desc');
});

test('Open Settings is offered except for a restriction the user cannot change', () => {
  for (const auth of ['denied', 'not_determined', 'disabled', 'unknown']) {
    assert.equal(ssidPermissionBanner(blocked(auth)).showSettings, true, auth);
  }
  assert.equal(ssidPermissionBanner(blocked('restricted')).show, true);
  assert.equal(ssidPermissionBanner(blocked('restricted')).showSettings, false);
});

test('every banner and status-line key exists in all five locales', async () => {
  const { readFile } = await import('node:fs/promises');
  const keys = [
    'wifi_permission.desc', 'wifi_permission.desc_denied', 'wifi_permission.desc_restricted',
    'wifi_permission.desc_not_determined', 'wifi_permission.desc_disabled',
    'automation.why.net_unknown', 'automation.why.net_unknown_denied', 'automation.why.net_unknown_restricted',
    'automation.why.net_unknown_disabled', 'automation.why.net_unknown_not_allowed', 'automation.why.net_unknown_roaming',
  ];
  for (const lang of ['en', 'ko', 'ja', 'zh', 'es']) {
    const dict = JSON.parse(await readFile(new URL(`../i18n/${lang}.json`, import.meta.url), 'utf8'));
    for (const key of keys) {
      const value = key.split('.').reduce((o, k) => o?.[k], dict);
      assert.equal(typeof value, 'string', `${lang}: ${key}`);
      assert.ok(value.length > 0, `${lang}: ${key}`);
    }
  }
});
