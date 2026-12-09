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

// T-335/D-276: names from before the shared API spec, kept for one release.
/** @deprecated use `generichashHash256` */
export declare function kupyna256(message: Buffer): Buffer;
/** @deprecated use `generichashHash512` */
export declare function kupyna512(message: Buffer): Buffer;
/** @deprecated use `PWHASH_SALT_BYTES` */
export declare const PWHASH_SALTBYTES: number;
/** @deprecated use `SecretStreamEncryptor.forBox` */
export declare class BoxEncryptor extends SecretStreamEncryptor {
  constructor(publicKey: Buffer, options?: TransformOptions);
}
/** @deprecated use `SecretStreamDecryptor.forBox` */
export declare class BoxDecryptor extends SecretStreamDecryptor {
  constructor(secretKey: Buffer, options?: TransformOptions);
}
/** @deprecated use `SecretStreamEncryptor.forBox384` */
export declare class Box384Encryptor extends SecretStreamEncryptor {
  constructor(publicKey: Buffer, options?: TransformOptions);
}
/** @deprecated use `SecretStreamDecryptor.forBox384` */
export declare class Box384Decryptor extends SecretStreamDecryptor {
  constructor(secretKey: Buffer, options?: TransformOptions);
}
/** @deprecated use `SecretStreamEncryptor.forBox512` */
export declare class Box512Encryptor extends SecretStreamEncryptor {
  constructor(publicKey: Buffer, options?: TransformOptions);
}
/** @deprecated use `SecretStreamDecryptor.forBox512` */
export declare class Box512Decryptor extends SecretStreamDecryptor {
  constructor(secretKey: Buffer, options?: TransformOptions);
}
/** @deprecated use `SecretStreamEncryptor.forPassphrase` */
export declare class PassphraseEncryptor extends SecretStreamEncryptor {
  constructor(passphrase: Buffer, options?: TransformOptions);
}
/** @deprecated use `SecretStreamDecryptor.forPassphrase` */
export declare class PassphraseDecryptor extends SecretStreamDecryptor {
  constructor(passphrase: Buffer, options?: TransformOptions);
}
