// Typings for js/index.js: every native export (napi-generated, with its doc comments and
// `@deprecated` tags) plus the pure-JS stream classes of js/secretstream.js.

import { Transform, TransformOptions } from 'node:stream';

export * from '../native/index';

/** Encrypts a byte stream into a stream file (the bytes `uacrypt encrypt` writes) under a 32-byte key. */
export declare class SecretStreamEncryptor extends Transform {
  constructor(key: Buffer, options?: TransformOptions);
  /** `crypto_box` sealed to a 32-byte public key as a stream - the same bytes `boxSeal` returns. */
  static forBox(publicKey: Buffer, options?: TransformOptions): SecretStreamEncryptor;
  /** `crypto_box384` counterpart of `forBox` (48-byte public key). */
  static forBox384(publicKey: Buffer, options?: TransformOptions): SecretStreamEncryptor;
  /** `crypto_box512` counterpart of `forBox` (64-byte public key). */
  static forBox512(publicKey: Buffer, options?: TransformOptions): SecretStreamEncryptor;
  /** A passphrase file (the bytes `uacrypt encrypt --passphrase` writes). Runs Argon2id on the calling thread. */
  static forPassphrase(passphrase: Buffer, options?: TransformOptions): SecretStreamEncryptor;
}

/** Decrypts a stream file under a 32-byte key; fails if it was tampered with, truncated or has trailing data. */
export declare class SecretStreamDecryptor extends Transform {
  constructor(key: Buffer, options?: TransformOptions);
  /** Reads a `crypto_box` stream (or a `boxSeal` blob) with a 32-byte secret key, in bounded memory. */
  static forBox(secretKey: Buffer, options?: TransformOptions): SecretStreamDecryptor;
  /** `crypto_box384` counterpart of `forBox` (48-byte secret key). */
  static forBox384(secretKey: Buffer, options?: TransformOptions): SecretStreamDecryptor;
  /** `crypto_box512` counterpart of `forBox` (64-byte secret key). */
  static forBox512(secretKey: Buffer, options?: TransformOptions): SecretStreamDecryptor;
  /** Reads a passphrase file; a wrong passphrase errors at the first record. */
  static forPassphrase(passphrase: Buffer, options?: TransformOptions): SecretStreamDecryptor;
}

/** The `code` of every error this package throws (docs/api-spec.md). */
export type DstuErrorCode = 'ERR_DSTU_ARGUMENT' | 'ERR_DSTU_CRYPTO' | 'ERR_DSTU_STATE';
