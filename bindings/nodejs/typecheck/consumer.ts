// T-336: written the way a TypeScript user would call the package, and only type-checked
// (`tsc --noEmit --strict`, part of `npm run lint`). A declaration that drifts from how the API is
// used - a wrong argument count, return type or class shape - fails to compile here; the runtime
// behind each name is pinned by test/api-spec.test.js.

import { Readable, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import * as dstu from '../js/index';

const message: Buffer = Buffer.from('message');

const secretboxKey: Buffer = dstu.secretboxKeygen();
const opened: Buffer = dstu.secretboxOpen(secretboxKey, dstu.secretboxSeal(secretboxKey, message));

const boxSecret: Buffer = dstu.boxKeygen();
const boxSealed: Buffer = dstu.boxSeal(dstu.boxPublicKey(boxSecret), message);
const boxOpened: Buffer = dstu.boxOpen(boxSecret, boxSealed);
const box384: Buffer = dstu.box384Open(dstu.box384Keygen(), Buffer.alloc(0));
const box512: Buffer = dstu.box512Seal(dstu.box512PublicKey(dstu.box512Keygen()), message);

const authKey: Buffer = dstu.authKeygen();
dstu.authVerify(authKey, message, dstu.auth(authKey, message));
const subkey: Buffer = dstu.kdfDeriveSubkey(dstu.kdfKeygen(), 1, Buffer.from('context!'));
const digest: Buffer = dstu.generichashHash256(message);
const digest384: Buffer = dstu.generichashHash384(message);
const digest512: Buffer = dstu.generichashHash512(message);
const streamKey: Buffer = dstu.streamKeygen();
const decrypted: Buffer = dstu.streamDecrypt(streamKey, dstu.streamEncrypt(streamKey, message));
const random: Buffer = dstu.randombytesBuf(dstu.SECRETBOX_KEY_BYTES);

const signingKey: Buffer = dstu.sign257Keygen();
const signature: Buffer = dstu.sign257Message(signingKey, message);
const verified: boolean = dstu.sign257Verify(dstu.sign257VerifyingKey(signingKey), message, signature);
const digestSigned: Buffer = dstu.sign257Digest(signingKey, digest);
const digestVerified: boolean = dstu.sign257VerifyDigest(dstu.sign257VerifyingKey(signingKey), digest, digestSigned);
const signingKey431: Buffer = dstu.sign431Keygen();
const digest431 = Buffer.alloc(dstu.SIGN431_DIGEST_BYTES);
const signature431: Buffer = dstu.sign431Message(signingKey431, message);
const verified431: boolean = dstu.sign431Verify(dstu.sign431VerifyingKey(signingKey431), message, signature431);
const digestVerified431: boolean = dstu.sign431VerifyDigest(
  dstu.sign431VerifyingKey(signingKey431), digest431, dstu.sign431Digest(signingKey431, digest431));

const passwordHash: string = dstu.pwhashHashPassword(message, dstu.PWHASH_INTERACTIVE);
const passwordOk: boolean = dstu.pwhashVerifyPassword(message, passwordHash);
const derived: Buffer = dstu.pwhashDeriveKey(message, Buffer.alloc(dstu.PWHASH_SALT_BYTES), dstu.PWHASH_INTERACTIVE);
dstu.selfTest();

const ssKey: Buffer = dstu.secretstreamKeygen();
const push = new dstu.SecretStreamPushState(ssKey);
const pushed: dstu.SecretStreamPushResult = push.push(dstu.SECRETSTREAM_TAG_FINAL, message);
const pull = new dstu.SecretStreamPullState(ssKey, push.header);
const pulled: dstu.SecretStreamPullResult = pull.pull(dstu.SECRETSTREAM_TAG_FINAL, pushed.ciphertext, pushed.authTag);
const pulledTag: number = pulled.tag;
const finalized: boolean = push.isFinalized() && pull.isFinalized();

const encoder = dstu.SecretStreamFileEncryptor.passphraseSeal(Buffer.from('pw'));
const fileBytes: Buffer = Buffer.concat([encoder.prefix, encoder.sealFinal(message)]);
const decoder = dstu.SecretStreamFileDecryptor.passphraseOpen(
  fileBytes.subarray(0, dstu.PASSPHRASE_FILE_HEADER_BYTES),
  Buffer.from('pw'),
);
const fed: Buffer = decoder.feed(fileBytes.subarray(dstu.PASSPHRASE_FILE_HEADER_BYTES, decoder.nextLen()));
const tail: Buffer = decoder.finish();

async function streams(sink: Writable): Promise<void> {
  await pipeline(Readable.from([message]), new dstu.SecretStreamEncryptor(ssKey), sink);
  await pipeline(Readable.from([fileBytes]), dstu.SecretStreamDecryptor.forBox(boxSecret), sink);
  const sealed: dstu.SecretStreamEncryptor = dstu.SecretStreamEncryptor.forBox(dstu.boxPublicKey(boxSecret));
  sealed.end();
}

export const used: unknown[] = [
  opened, boxOpened, box384, box512, subkey, digest512, decrypted, random, verified,
  digestVerified, verified431, digestVerified431, passwordOk, derived, pulledTag, finalized, fed, tail, streams,
];
