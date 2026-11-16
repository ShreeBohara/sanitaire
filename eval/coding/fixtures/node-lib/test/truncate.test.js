import { test } from 'node:test';
import assert from 'node:assert/strict';
import { truncate } from '../src/truncate.js';

test('keeps short text', () => {
  assert.equal(truncate('short', 10), 'short');
});
