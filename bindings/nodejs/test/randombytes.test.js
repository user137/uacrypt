'use strict';

/**
 * `randombytes` - returns the requested length, two calls are not identical, and a size that is
 * not a whole number in range is refused. Mirrors bindings/python/tests/test_randombytes.py.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const dstu = require('../js/index.js');

test('returns requested length', () => {
  assert.strictEqual(dstu.randombytesBuf(32).length, 32);
});

test('zero length returns empty', () => {
  assert.deepStrictEqual(dstu.randombytesBuf(0), Buffer.alloc(0));
});

test('two calls are not identical', () => {
  assert.notDeepStrictEqual(dstu.randombytesBuf(32), dstu.randombytesBuf(32));
});

test('a size that is not a whole number in range is refused, not wrapped or rounded', () => {
  for (const size of [NaN, Infinity, 1.5, -1, 2 ** 32, 2 ** 32 + 16]) {
    assert.throws(() => dstu.randombytesBuf(size), { code: 'ERR_DSTU_ARGUMENT' }, String(size));
  }
});
