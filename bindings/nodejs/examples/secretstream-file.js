'use strict';

// crypto_secretstream: encrypt/decrypt a file incrementally, chunk by chunk, via the
// stream.Transform SecretStreamEncryptor/SecretStreamDecryptor pair (docs/DECISIONS.md D-118).
// The wire format matches `uacrypt encrypt`/`decrypt` exactly - a file this writes is decryptable
// by the `uacrypt` CLI and vice versa. Neither the plaintext nor the encrypted file is ever whole
// in memory.
//
// Run: node examples/secretstream-file.js

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pipeline } = require('node:stream/promises');
const dstu = require('../js/index.js');

function* message() {
  for (let i = 0; i < 1000; i++) {
    yield 'a message spread across more than one 8 KiB chunk\n';
  }
}

async function main() {
  const key = dstu.secretstreamKeygen();

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dstu-node-example-'));
  try {
    const plainPath = path.join(tmpDir, 'message.txt');
    const encryptedPath = path.join(tmpDir, 'message.enc');
    const decryptedPath = path.join(tmpDir, 'message.dec');
    await pipeline(message, fs.createWriteStream(plainPath));

    // pipeline resolves only once the file itself is written, and rejects if any stream fails.
    await pipeline(
      fs.createReadStream(plainPath),
      new dstu.SecretStreamEncryptor(key),
      fs.createWriteStream(encryptedPath),
    );

    // A cut or damaged file shows only when its bad chunk is reached: use the plaintext only after
    // pipeline resolves.
    await pipeline(
      fs.createReadStream(encryptedPath),
      new dstu.SecretStreamDecryptor(key),
      fs.createWriteStream(decryptedPath),
    );

    // The example's own check; it does load both files.
    assert.deepStrictEqual(fs.readFileSync(decryptedPath), fs.readFileSync(plainPath));
    const plainSize = fs.statSync(plainPath).size;
    const encryptedSize = fs.statSync(encryptedPath).size;
    console.log(`${plainSize} bytes -> ${encryptedSize} bytes on disk, round-tripped OK`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
