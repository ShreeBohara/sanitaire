import { test } from 'node:test';
import assert from 'node:assert/strict';
import { slugify } from '../src/slugify.js';

test('lowercases and joins words', () => {
  assert.equal(slugify('Hello World'), 'hello-world');
});

test('drops punctuation at the ends', () => {
  assert.equal(slugify('  Hello, World!  '), 'hello-world');
});

test('uses a custom separator', () => {
  assert.equal(slugify('Hello World', { separator: '_' }), 'hello_world');
});
