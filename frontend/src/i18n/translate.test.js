import { test } from 'node:test';
import assert from 'node:assert/strict';
import { translate } from './translate.js';

const translations = {
  en: { a: { hello: 'Hello {name}', only_en: 'English only' }, plain: 'Plain' },
  ko: { a: { hello: '안녕 {name}' } },
};

test('translate uses the requested locale and fills placeholders', () => {
  assert.equal(translate(translations, 'ko', 'a.hello', { name: 'Kim' }), '안녕 Kim');
  assert.equal(translate(translations, 'en', 'a.hello'), 'Hello {name}');
});

test('translate falls back to English, then to the key', () => {
  assert.equal(translate(translations, 'ko', 'a.only_en'), 'English only');
  assert.equal(translate(translations, 'ko', 'plain'), 'Plain');
  assert.equal(translate(translations, 'xx', 'plain'), 'Plain');
  assert.equal(translate(translations, 'ko', 'a.missing'), 'a.missing');
  assert.equal(translate(translations, 'ko', 'plain.deeper'), 'plain.deeper');
  // A group, not a string.
  assert.equal(translate(translations, 'ko', 'a'), 'a');
});
