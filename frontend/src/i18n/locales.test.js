import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const langs = ['en', 'ko', 'ja', 'zh', 'es'];
const load = (lang) => JSON.parse(readFileSync(new URL(`./${lang}.json`, import.meta.url), 'utf8'));

// flatten maps every leaf of a locale file to its dotted key.
function flatten(obj, prefix = '', out = {}) {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v)) flatten(v, key, out);
    else out[key] = v;
  }
  return out;
}

const placeholders = (s) => [...new Set(s.match(/\{\w+\}/g) ?? [])].sort();

test('every locale has the same keys as English', () => {
  const en = Object.keys(flatten(load('en'))).sort();
  for (const lang of langs.slice(1)) {
    const keys = Object.keys(flatten(load(lang))).sort();
    assert.deepEqual(
      { missing: en.filter((k) => !keys.includes(k)), extra: keys.filter((k) => !en.includes(k)) },
      { missing: [], extra: [] },
      lang,
    );
  }
});

test('every translation is a string with the same placeholders as English', () => {
  const en = flatten(load('en'));
  for (const lang of langs) {
    const messages = flatten(load(lang));
    for (const [key, value] of Object.entries(messages)) {
      assert.equal(typeof value, 'string', `${lang}: ${key}`);
      if (key in en) assert.deepEqual(placeholders(value), placeholders(en[key]), `${lang}: ${key}`);
    }
  }
});

test('notification strings exist in every language', () => {
  for (const lang of langs) {
    const messages = load(lang);
    for (const key of ['section_notifications', 'notify_auto_changes', 'notify_auto_changes_hint']) {
      assert.ok(messages.settings[key], `${lang}: settings.${key}`);
    }
  }
  // Localized, not an English copy.
  for (const lang of langs.slice(1)) {
    assert.notEqual(load(lang).settings.notify_auto_changes, load('en').settings.notify_auto_changes);
  }
});

// Every state the Go watcher reports (WatchState* in internal/app) needs a
// status line, and the managed-tunnel note must exist, in every language.
test('watch folder strings exist and are localized in every language', () => {
  const states = ['invalid', 'pending', 'removed', 'error', 'name_used', 'conflict'];
  const en = load('en');
  for (const lang of langs) {
    const messages = load(lang);
    for (const state of states) assert.ok(messages.settings[`watch_file_${state}`], `${lang}: watch_file_${state}`);
    assert.ok(messages.tunnel.folder_managed, `${lang}: tunnel.folder_managed`);
    if (lang !== 'en') {
      assert.notEqual(messages.settings.watch_file_name_used, en.settings.watch_file_name_used, lang);
      assert.notEqual(messages.tunnel.folder_managed, en.tunnel.folder_managed, lang);
    }
  }
});
