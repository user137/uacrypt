<?php

// T-208: PHPStan analysis-time stub for the dstu_core_php compiled extension's own surface -
// every dstu_core_* function/class below is defined in Rust (src/*.rs, ext-php-rs), not in any
// .php file, so PHPStan would otherwise report every call as an unknown function/class. Never
// loaded at runtime (PHPStan's own stubFiles mechanism, phpstan.neon) - this file only teaches the
// analyzer the real signatures src/*.rs already implements; it does not implement anything itself.
// Keep this file in sync by hand when a new function/class/constant is added to src/*.rs - there is
// no automated generator for this (same manual-sync tradeoff this project already accepts for
// FUZZ_TARGETS/CAPI_EXAMPLES in xtask/src/main.rs).

// --- crypto_secretbox ---
function dstu_core_secretbox_keygen(): string {}
function dstu_core_secretbox_seal(string $key, string $plaintext): string {}
function dstu_core_secretbox_open(string $key, string $sealed): string {}

// --- crypto_box ---
function dstu_core_box_keygen(): string {}
function dstu_core_box_public_key(string $secret_key): string {}
function dstu_core_box_seal(string $public_key, string $message): string {}
function dstu_core_box_open(string $secret_key, string $sealed): string {}

// --- crypto_box384 (l(p)=384 sibling of crypto_box, T-297) ---
function dstu_core_box384_keygen(): string {}
function dstu_core_box384_public_key(string $secret_key): string {}
function dstu_core_box384_seal(string $public_key, string $message): string {}
function dstu_core_box384_open(string $secret_key, string $sealed): string {}
// --- crypto_box512 (l(p)=512 sibling of crypto_box, T-193/T-204) ---
function dstu_core_box512_keygen(): string {}
function dstu_core_box512_public_key(string $secret_key): string {}
function dstu_core_box512_seal(string $public_key, string $message): string {}
function dstu_core_box512_open(string $secret_key, string $sealed): string {}

// --- crypto_secretstream ---
function dstu_core_secretstream_keygen(): string {}

/** Encrypting half of a crypto_secretstream session - see DstuCoreSecretStreamPullState. */
class DstuCoreSecretStreamPushState
{
    public function __construct(string $key) {}

    public function header(): string
    {
        return '';
    }

    public function is_finalized(): bool
    {
        return false;
    }

    /** @return string[] [ciphertext, auth_tag] */
    public function push(int $tag, string $plaintext): array
    {
        return [];
    }
}

/** Decrypting half of a crypto_secretstream session. */
class DstuCoreSecretStreamPullState
{
    public function __construct(string $key, string $header) {}

    public function is_finalized(): bool
    {
        return false;
    }

    /** @return array{0: int, 1: string} [tag, plaintext] */
    public function pull(int $tag_byte, string $ciphertext, string $auth_tag): array
    {
        return [0, ''];
    }
}

/** Stream-file writer (T-284): the core codec's framing. */
class DstuCoreSecretStreamFileEncryptor
{
    public function __construct(string $key) {}

    public static function box_seal(string $public_key): self
    {
        return new self('');
    }

    public static function box384_seal(string $public_key): self
    {
        return new self('');
    }
    public static function box512_seal(string $public_key): self
    {
        return new self('');
    }

    public static function passphrase_seal(string $passphrase): self
    {
        return new self('');
    }

    public function prefix(): string
    {
        return '';
    }

    public function seal_chunk(string $chunk): string
    {
        return '';
    }

    public function seal_final(string $last): string
    {
        return '';
    }
}

/** Stream-file reader (T-284): feed next_len() bytes at a time, finish() at end of input. */
class DstuCoreSecretStreamFileDecryptor
{
    public function __construct(string $key) {}

    public static function box_open(string $secret_key, string $prefix): self
    {
        return new self('');
    }

    public static function box384_open(string $secret_key, string $prefix): self
    {
        return new self('');
    }
    public static function box512_open(string $secret_key, string $prefix): self
    {
        return new self('');
    }

    public static function passphrase_open(string $header, string $passphrase): self
    {
        return new self('');
    }

    public function next_len(): int
    {
        return 0;
    }

    public function feed(string $data): string
    {
        return '';
    }

    public function finish(): string
    {
        return '';
    }
}

// --- crypto_sign (DSTU 4145 m=163) ---
/** @deprecated DSTU 4145 m=163 gives about 80-bit security; use the dstu_core_sign257_* functions. */
function dstu_core_sign_keygen(): string {}
/** @deprecated DSTU 4145 m=163 gives about 80-bit security; use the dstu_core_sign257_* functions. */
function dstu_core_sign_verifying_key(string $signing_key): string {}
/** @deprecated DSTU 4145 m=163 gives about 80-bit security; use the dstu_core_sign257_* functions. */
function dstu_core_sign_message(string $signing_key, string $message): string {}
/** @deprecated DSTU 4145 m=163 gives about 80-bit security; use the dstu_core_sign257_* functions. */
function dstu_core_sign_verify(string $verifying_key, string $message, string $signature): bool {}
/** @deprecated DSTU 4145 m=163 gives about 80-bit security; use the dstu_core_sign257_* functions. */
function dstu_core_sign_digest(string $signing_key, string $digest): string {}
/** @deprecated DSTU 4145 m=163 gives about 80-bit security; use the dstu_core_sign257_* functions. */
function dstu_core_sign_verify_digest(string $verifying_key, string $digest, string $signature): bool {}

// --- crypto_sign257 (DSTU 4145 m=257, T-199/T-204) ---
function dstu_core_sign257_keygen(): string {}
function dstu_core_sign257_verifying_key(string $signing_key): string {}
function dstu_core_sign257_message(string $signing_key, string $message): string {}
function dstu_core_sign257_verify(string $verifying_key, string $message, string $signature): bool {}
function dstu_core_sign257_digest(string $signing_key, string $digest): string {}
function dstu_core_sign257_verify_digest(string $verifying_key, string $digest, string $signature): bool {}

// --- crypto_sign431 (DSTU 4145 m=431, T-338) ---
function dstu_core_sign431_keygen(): string {}
function dstu_core_sign431_verifying_key(string $signing_key): string {}
function dstu_core_sign431_message(string $signing_key, string $message): string {}
function dstu_core_sign431_verify(string $verifying_key, string $message, string $signature): bool {}
function dstu_core_sign431_digest(string $signing_key, string $digest): string {}
function dstu_core_sign431_verify_digest(string $verifying_key, string $digest, string $signature): bool {}

// --- key_line ---
function dstu_core_key_line_encode(string $kind, string $key): string {}
function dstu_core_key_line_decode(string $expected_kind, string $line): string {}

// --- crypto_pwhash ---
const DSTU_CORE_PWHASH_INTERACTIVE = 0;
const DSTU_CORE_PWHASH_MODERATE = 1;
const DSTU_CORE_PWHASH_SENSITIVE = 2;

function dstu_core_pwhash_hash_password(string $password, int $strength): string {}
function dstu_core_pwhash_verify_password(string $password, string $hash): bool {}
function dstu_core_pwhash_derive_key(string $password, string $salt, int $strength): string {}
// T-335/D-276: the shared API spec's size constants.
const DSTU_CORE_AUTH_KEY_BYTES = 32;
const DSTU_CORE_AUTH_TAG_BYTES = 32;
const DSTU_CORE_BOX_SECRET_KEY_BYTES = 32;
const DSTU_CORE_BOX_PUBLIC_KEY_BYTES = 32;
const DSTU_CORE_BOX_CLASSICAL_SECURITY_BITS = 128;
const DSTU_CORE_BOX_OPEN_MIN_OVERHEAD = 183;
const DSTU_CORE_BOX_SEAL_STREAM_PREFIX_BYTES = 162;
const DSTU_CORE_BOX_OPEN_STREAM_PREFIX_BYTES = 129;
const DSTU_CORE_BOX384_SECRET_KEY_BYTES = 48;
const DSTU_CORE_BOX384_PUBLIC_KEY_BYTES = 48;
const DSTU_CORE_BOX384_CLASSICAL_SECURITY_BITS = 192;
const DSTU_CORE_BOX384_OPEN_MIN_OVERHEAD = 231;
const DSTU_CORE_BOX384_SEAL_STREAM_PREFIX_BYTES = 210;
const DSTU_CORE_BOX384_OPEN_STREAM_PREFIX_BYTES = 177;
const DSTU_CORE_BOX512_SECRET_KEY_BYTES = 64;
const DSTU_CORE_BOX512_PUBLIC_KEY_BYTES = 64;
const DSTU_CORE_BOX512_CLASSICAL_SECURITY_BITS = 256;
const DSTU_CORE_BOX512_OPEN_MIN_OVERHEAD = 311;
const DSTU_CORE_BOX512_SEAL_STREAM_PREFIX_BYTES = 290;
const DSTU_CORE_BOX512_OPEN_STREAM_PREFIX_BYTES = 257;
const DSTU_CORE_GENERICHASH256_BYTES = 32;
const DSTU_CORE_GENERICHASH384_BYTES = 48;
const DSTU_CORE_GENERICHASH512_BYTES = 64;
const DSTU_CORE_KDF_KEY_BYTES = 32;
const DSTU_CORE_KDF_CONTEXT_BYTES = 8;
const DSTU_CORE_KDF_SUBKEY_BYTES = 32;
const DSTU_CORE_PWHASH_SALT_BYTES = 16;
const DSTU_CORE_PWHASH_KEY_BYTES = 32;
const DSTU_CORE_PWHASH_STR_BYTES = 128;
const DSTU_CORE_PASSPHRASE_FILE_HEADER_BYTES = 28;
const DSTU_CORE_PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES = 61;
const DSTU_CORE_SECRETBOX_KEY_BYTES = 32;
const DSTU_CORE_SECRETBOX_OVERHEAD = 49;
const DSTU_CORE_SECRETSTREAM_KEY_BYTES = 32;
const DSTU_CORE_SECRETSTREAM_HEADER_BYTES = 32;
const DSTU_CORE_SECRETSTREAM_TAG_BYTES = 16;
const DSTU_CORE_SECRETSTREAM_CHUNK_BYTES = 8192;
const DSTU_CORE_SECRETSTREAM_FILE_PREFIX_BYTES = 33;
const DSTU_CORE_SECRETSTREAM_RECORD_OVERHEAD_BYTES = 21;
const DSTU_CORE_SECRETSTREAM_MAX_RECORD_BYTES = 8213;
const DSTU_CORE_SIGN_PRIVATE_KEY_BYTES = 21;
const DSTU_CORE_SIGN_PUBLIC_KEY_BYTES = 42;
const DSTU_CORE_SIGN_SIGNATURE_BYTES = 42;
const DSTU_CORE_SIGN_DIGEST_BYTES = 32;
const DSTU_CORE_SIGN_CLASSICAL_SECURITY_BITS = 80;
const DSTU_CORE_SIGN257_PRIVATE_KEY_BYTES = 33;
const DSTU_CORE_SIGN257_PUBLIC_KEY_BYTES = 66;
const DSTU_CORE_SIGN257_SIGNATURE_BYTES = 66;
const DSTU_CORE_SIGN257_DIGEST_BYTES = 32;
const DSTU_CORE_SIGN257_CLASSICAL_SECURITY_BITS = 128;
const DSTU_CORE_SIGN431_PRIVATE_KEY_BYTES = 54;
const DSTU_CORE_SIGN431_PUBLIC_KEY_BYTES = 108;
const DSTU_CORE_SIGN431_SIGNATURE_BYTES = 108;
const DSTU_CORE_SIGN431_DIGEST_BYTES = 48;
const DSTU_CORE_SIGN431_CLASSICAL_SECURITY_BITS = 192;
const DSTU_CORE_STREAM_KEY_BYTES = 32;
const DSTU_CORE_STREAM_OVERHEAD = 32;

// --- crypto_auth ---
function dstu_core_auth_keygen(): string {}
function dstu_core_auth(string $key, string $message): string {}
function dstu_core_auth_verify(string $key, string $message, string $tag): void {}

// --- crypto_kdf ---
function dstu_core_kdf_keygen(): string {}
function dstu_core_kdf_derive_subkey(string $master_key, int $subkey_id, string $context): string {}

// --- crypto_generichash ---
function dstu_core_generichash_hash256(string $message): string {}
function dstu_core_generichash_hash384(string $message): string {}
function dstu_core_generichash_hash512(string $message): string {}

class DstuCoreKupyna256Hasher
{
    public function __construct() {}

    public function update(string $data): void {}

    public function finalize(): string
    {
        return '';
    }
}

class DstuCoreKupyna384Hasher
{
    public function __construct() {}

    public function update(string $data): void {}

    public function finalize(): string
    {
        return '';
    }
}

class DstuCoreKupyna512Hasher
{
    public function __construct() {}

    public function update(string $data): void {}

    public function finalize(): string
    {
        return '';
    }
}

// --- crypto_stream ---
function dstu_core_stream_keygen(): string {}
function dstu_core_stream_encrypt(string $key, string $plaintext): string {}
function dstu_core_stream_decrypt(string $key, string $sealed): string {}

// --- randombytes ---
function dstu_core_randombytes_buf(int $size): string {}

// --- misc ---
function dstu_core_self_test(): void {}

/** Always throws DstuCoreException carrying $message - see src/error.rs's own doc comment.
 * `lib/DstuCoreSecretStream.php` calls this instead of `throw new DstuCoreException(...)` since
 * that class has no public constructor reachable from pure PHP. */
function dstu_core_throw_error(string $message): never {}

const DSTU_CORE_SECRETSTREAM_TAG_MESSAGE = 0x00;
const DSTU_CORE_SECRETSTREAM_TAG_PUSH = 0x01;
const DSTU_CORE_SECRETSTREAM_TAG_REKEY = 0x02;
const DSTU_CORE_SECRETSTREAM_TAG_FINAL = 0x03;

/** Thrown by every crypto-operation failure this extension can raise - see src/error.rs. Only
 * ever constructed internally (no #[php_impl]) - not constructible from pure PHP. */
class DstuCoreException extends \Exception {}
