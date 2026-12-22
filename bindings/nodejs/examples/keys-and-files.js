'use strict';

// Four jobs with real files: keep a key in a file, encrypt with a passphrase, encrypt to a public
// key, sign a large file. No file is ever whole in memory, and `uacrypt` can use every file made
// here.
//
// Run: node examples/keys-and-files.js [an empty directory to leave the files in]

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pipeline } = require('node:stream/promises');
const dstu = require('../js/index.js');

function saveKey(file, kind, key) {
  // Never replaces a key that is already there. Only the owner can read the file; on Windows the
  // mode does nothing, and the rights come from the folder.
  fs.writeFileSync(file, dstu.keyLineEncode(kind, key), { flag: 'wx', mode: 0o600 });
}

function loadKey(file, kind) {
  // Refuses a damaged file and a key of another kind.
  return dstu.keyLineDecode(kind, fs.readFileSync(file));
}

// pipeline resolves only once the file itself is written, and rejects if any stream fails.
function saveEncrypted(source, encryptor, target) {
  return pipeline(fs.createReadStream(source), encryptor, fs.createWriteStream(target));
}

// A cut or damaged file shows only when its bad chunk is reached, so the plaintext gets its real
// name after the last chunk is checked.
async function saveDecrypted(source, decryptor, target) {
  const part = `${target}.part`;
  // As in saveKey: never replaces a file, and only the owner can read the new one.
  const fd = fs.openSync(part, 'wx', 0o600);
  try {
    await pipeline(fs.createReadStream(source), decryptor, fs.createWriteStream(part, { fd }));
    fs.renameSync(part, target);
  } catch (err) {
    fs.rmSync(part, { force: true });
    throw err;
  }
}

async function keyInAFile(dir, report) {
  saveKey(path.join(dir, 'symmetric.key'), 'symmetric', dstu.secretstreamKeygen());

  const key = loadKey(path.join(dir, 'symmetric.key'), 'symmetric');
  await saveEncrypted(report, new dstu.SecretStreamEncryptor(key), path.join(dir, 'report.enc'));
  console.log('saved a key, loaded it and encrypted a file with it');
}

async function passphrase(dir, report) {
  // Each side runs Argon2id once: about a second and 256 MiB of memory.
  const secret = Buffer.from('correct horse battery staple');
  const encrypted = path.join(dir, 'report.pass');
  await saveEncrypted(report, dstu.SecretStreamEncryptor.forPassphrase(secret), encrypted);

  const decryptor = dstu.SecretStreamDecryptor.forPassphrase(secret);
  await saveDecrypted(encrypted, decryptor, path.join(dir, 'report.from-pass'));
  console.log('encrypted and decrypted a file with a passphrase');
}

async function toAPublicKey(dir, report) {
  const generated = dstu.box384Keygen();
  saveKey(path.join(dir, 'box-secret.key'), 'box384-secret', generated);
  saveKey(path.join(dir, 'box-public.key'), 'box384-public', dstu.box384PublicKey(generated));

  // The sender needs the public key only.
  const publicKey = loadKey(path.join(dir, 'box-public.key'), 'box384-public');
  const encrypted = path.join(dir, 'report.box');
  await saveEncrypted(report, dstu.SecretStreamEncryptor.forBox384(publicKey), encrypted);

  const secretKey = loadKey(path.join(dir, 'box-secret.key'), 'box384-secret');
  const decryptor = dstu.SecretStreamDecryptor.forBox384(secretKey);
  await saveDecrypted(encrypted, decryptor, path.join(dir, 'report.from-box'));
  console.log('encrypted a file to a public key and decrypted it with the secret key');
}

async function hashFile(file) {
  const hasher = new dstu.Kupyna256Hasher();
  for await (const chunk of fs.createReadStream(file)) {
    hasher.update(chunk);
  }
  return hasher.finalize();
}

async function signALargeFile(dir, report) {
  const signingKey = dstu.sign257Keygen();
  const verifyingKey = dstu.sign257VerifyingKey(signingKey);
  saveKey(path.join(dir, 'sign-secret.key'), 'sign257-secret', signingKey);
  saveKey(path.join(dir, 'sign-public.key'), 'sign257-public', verifyingKey);

  const signature = dstu.sign257Digest(signingKey, await hashFile(report));
  fs.writeFileSync(path.join(dir, 'report.sig'), signature);

  assert.ok(dstu.sign257VerifyDigest(verifyingKey, await hashFile(report), signature));
  console.log('hashed a file in parts, signed the hash and verified the signature');
}

function* reportLines() {
  for (let number = 0; number <= 20000; number++) {
    yield `line ${String(number).padStart(5, '0')} of a report\n`;
  }
}

async function run(dir) {
  const report = path.join(dir, 'report.bin');
  await pipeline(reportLines, fs.createWriteStream(report));

  await keyInAFile(dir, report);
  await passphrase(dir, report);
  await toAPublicKey(dir, report);
  await signALargeFile(dir, report);
}

async function main() {
  if (process.argv.length > 2) {
    await run(process.argv[2]);
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dstu-node-example-'));
  try {
    await run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
