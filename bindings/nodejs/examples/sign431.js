'use strict';

// crypto_sign431 (DSTU 4145 m=431, T-338): generate a signing keypair, sign a message,
// verify it.
//
// Run: node examples/sign431.js

const assert = require('node:assert/strict');
const dstu = require('../js/index.js');

function main() {
  const signingKey = dstu.sign431Keygen();
  const verifyingKey = dstu.sign431VerifyingKey(signingKey);

  const message = Buffer.from('a message whose origin and integrity matter');
  const signature = dstu.sign431Message(signingKey, message);
  assert.strictEqual(dstu.sign431Verify(verifyingKey, message, signature), true);
  console.log(`signed and verified a ${message.length}-byte message`);

  if (!dstu.sign431Verify(verifyingKey, Buffer.from('a different message'), signature)) {
    console.log('signature over a different message correctly rejected');
  }
}

main();
