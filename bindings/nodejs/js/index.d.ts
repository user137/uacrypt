// Typings for js/index.js: every native export (napi-generated, with its doc comments and
// `@deprecated` tags) plus the pure-JS stream classes of js/secretstream.js.

import { Transform, TransformOptions } from 'node:stream';

export * from '../native/index';

/** Encrypts a byte stream into a stream file (the bytes `uacrypt encrypt` writes) under a 32-byte key. */
export declare class SecretStreamEncryptor extends Transform {
  constructor(key: Buffer, options?: TransformOptions);
}

/** Decrypts a stream file under a 32-byte key; fails if it was tampered with, truncated or has trailing data. */
export declare class SecretStreamDecryptor extends Transform {
  constructor(key: Buffer, options?: TransformOptions);
}

/** `crypto_box` sealed to a 32-byte public key as a stream - the same bytes `boxSeal` returns. */
export declare class BoxEncryptor extends SecretStreamEncryptor {
  constructor(publicKey: Buffer, options?: TransformOptions);
}

/** Reads a `crypto_box` stream (or a `boxSeal` blob) with a 32-byte secret key, in bounded memory. */
export declare class BoxDecryptor extends SecretStreamDecryptor {
  constructor(secretKey: Buffer, options?: TransformOptions);
}

/** `crypto_box384` counterpart of `BoxEncryptor` (48-byte public key). */
export declare class Box384Encryptor extends SecretStreamEncryptor {
  constructor(publicKey: Buffer, options?: TransformOptions);
}

/** `crypto_box384` counterpart of `BoxDecryptor` (48-byte secret key). */
export declare class Box384Decryptor extends SecretStreamDecryptor {
  constructor(secretKey: Buffer, options?: TransformOptions);
}

/** `crypto_box512` counterpart of `BoxEncryptor` (64-byte public key). */
export declare class Box512Encryptor extends SecretStreamEncryptor {
  constructor(publicKey: Buffer, options?: TransformOptions);
}

/** `crypto_box512` counterpart of `BoxDecryptor` (64-byte secret key). */
export declare class Box512Decryptor extends SecretStreamDecryptor {
  constructor(secretKey: Buffer, options?: TransformOptions);
}

/** A passphrase file (the bytes `uacrypt encrypt --passphrase` writes). Runs Argon2id on the calling thread. */
export declare class PassphraseEncryptor extends SecretStreamEncryptor {
  constructor(passphrase: Buffer, options?: TransformOptions);
}

/** Reads a passphrase file; a wrong passphrase errors at the first record. */
export declare class PassphraseDecryptor extends SecretStreamDecryptor {
  constructor(passphrase: Buffer, options?: TransformOptions);
}
