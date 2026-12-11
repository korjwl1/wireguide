import { test } from 'node:test';
import assert from 'node:assert/strict';
import { joinNotes } from './toast-notes.js';

test('joinNotes combines every non-empty note into one toast', () => {
  assert.equal(joinNotes([]), '');
  assert.equal(joinNotes(undefined), '');
  assert.equal(joinNotes(['', undefined]), '');
  assert.equal(joinNotes(['Automation rules not updated: x', '', 'shares Address 10.66.66.2/32 with home-vpn']),
    'Automation rules not updated: x\nshares Address 10.66.66.2/32 with home-vpn');
});
