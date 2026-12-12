'use strict';

/**
 * T-334(a): each curve-based module's classical security level equals the shared vector
 * (crates/dstu-core/tests/vectors/classical_security_bits.json), under the exact export names,
 * and the m=163 functions carry an `@deprecated` JSDoc tag in the published typings while the
 * m=257/box ones do not. Mirrors bindings/python/tests/test_classical_security_bits.py.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const dstu = require('../js/index.js');

const VECTOR = JSON.parse(fs.readFileSync(path.resolve(
  __dirname, '..', '..', '..', 'crates', 'dstu-core', 'tests', 'vectors', 'classical_security_bits.json',
), 'utf8'));

test('constants match the shared vector under their exact names', () => {
  assert.equal(dstu.SIGN_CLASSICAL_SECURITY_BITS, VECTOR.sign);
  assert.equal(dstu.SIGN257_CLASSICAL_SECURITY_BITS, VECTOR.sign257);
  assert.equal(dstu.SIGN431_CLASSICAL_SECURITY_BITS, VECTOR.sign431);
  assert.equal(dstu.BOX_CLASSICAL_SECURITY_BITS, VECTOR.box);
  assert.equal(dstu.BOX384_CLASSICAL_SECURITY_BITS, VECTOR.box384);
  assert.equal(dstu.BOX512_CLASSICAL_SECURITY_BITS, VECTOR.box512);
});

test('an application can enforce a minimum', () => {
  assert.ok(dstu.SIGN_CLASSICAL_SECURITY_BITS < 128);
  assert.ok(dstu.SIGN257_CLASSICAL_SECURITY_BITS >= 128);
  assert.ok(dstu.SIGN431_CLASSICAL_SECURITY_BITS >= 192);
});

/** The JSDoc block directly above `export declare function <name>(` in the typings. */
function jsdocAbove(typings, name) {
  const at = typings.indexOf(`export declare function ${name}(`);
  assert.notEqual(at, -1, name);
  const block = typings.lastIndexOf('/**', at);
  const text = typings.slice(block, at);
  assert.match(text, /\*\/\s*$/, `${name}: its JSDoc must sit right above it`);
  return text;
}

test('only the m=163 functions are marked @deprecated in the typings', () => {
  const typings = fs.readFileSync(path.join(__dirname, '..', 'native', 'index.d.ts'), 'utf8');
  for (const name of ['signKeygen', 'signVerifyingKey', 'signMessage', 'signVerify']) {
    assert.match(jsdocAbove(typings, name), /@deprecated/, name);
  }
  for (const name of ['sign257Keygen', 'sign257VerifyingKey', 'sign257Message', 'sign257Verify', 'sign431Keygen', 'sign431Verify', 'boxKeygen']) {
    assert.doesNotMatch(jsdocAbove(typings, name), /@deprecated/, name);
  }
});

test('the deprecated m=163 functions still work', () => {
  const signingKey = dstu.signKeygen();
  const signature = dstu.signMessage(signingKey, Buffer.from('legacy'));
  assert.equal(dstu.signVerify(dstu.signVerifyingKey(signingKey), Buffer.from('legacy'), signature), true);
});
