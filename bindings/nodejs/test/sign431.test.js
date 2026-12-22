'use strict';

/**
 * `crypto_sign431` (DSTU 4145 `m=431`) - `m=431` sibling of `crypto_sign` (T-338).
 * Correctness (round trip, determinism of the nonce derivation), rejection (wrong message/wrong
 * key), misuse (invalid signing key - zero/out-of-range, wrong-length verifying key/signature).
 * Mirrors bindings/python/tests/test_sign431.py.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const dstu = require('../js/index.js');

test('sign/verify round-trips', () => {
  const signingKey = dstu.sign431Keygen();
  const verifyingKey = dstu.sign431VerifyingKey(signingKey);
  const message = Buffer.from('a message whose origin and integrity matter');
  const signature = dstu.sign431Message(signingKey, message);
  assert.strictEqual(dstu.sign431Verify(verifyingKey, message, signature), true);
});

test('signing is deterministic', () => {
  const signingKey = dstu.sign431Keygen();
  const message = Buffer.from('same message every time');
  assert.deepStrictEqual(dstu.sign431Message(signingKey, message), dstu.sign431Message(signingKey, message));
});

test('wrong message is rejected', () => {
  const signingKey = dstu.sign431Keygen();
  const verifyingKey = dstu.sign431VerifyingKey(signingKey);
  const signature = dstu.sign431Message(signingKey, Buffer.from('original message'));
  assert.strictEqual(dstu.sign431Verify(verifyingKey, Buffer.from('a different message'), signature), false);
});

test('wrong key is rejected', () => {
  const signingKey = dstu.sign431Keygen();
  const otherVerifyingKey = dstu.sign431VerifyingKey(dstu.sign431Keygen());
  const message = Buffer.from('message');
  const signature = dstu.sign431Message(signingKey, message);
  assert.strictEqual(dstu.sign431Verify(otherVerifyingKey, message, signature), false);
});

test('zero signing key is rejected', () => {
  assert.throws(() => dstu.sign431VerifyingKey(Buffer.alloc(54)), { code: 'ERR_DSTU_ARGUMENT' });
});

test('wrong-length signing key is rejected', () => {
  assert.throws(() => dstu.sign431Message(Buffer.from('too short'), Buffer.from('message')), { code: 'ERR_DSTU_ARGUMENT' });
});

test('wrong-length verifying key is rejected', () => {
  assert.throws(() => dstu.sign431Verify(Buffer.from('too short'), Buffer.from('message'), Buffer.alloc(108)), { code: 'ERR_DSTU_ARGUMENT' });
});

test('wrong-length signature is rejected', () => {
  const signingKey = dstu.sign431Keygen();
  const verifyingKey = dstu.sign431VerifyingKey(signingKey);
  assert.throws(() => dstu.sign431Verify(verifyingKey, Buffer.from('message'), Buffer.from('too short')), { code: 'ERR_DSTU_ARGUMENT' });
});
