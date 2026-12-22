//! C ABI status codes (`docs/DECISIONS.md` D-148) - every fallible function that doesn't already
//! return a fixed-size output or a plain `bool` (see each module's own function doc comments)
//! returns one of these.
//!
//! Variant names are written in the exact `DSTU_*` form the generated header carries them under
//! verbatim (`cbindgen` does not rename them) rather than Rust's own `UpperCamelCase` convention -
//! `#[allow(non_camel_case_types)]` below is deliberate, not an oversight.

#![allow(non_camel_case_types)]

/// Status/error code returned by most fallible functions in this crate's C ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DstuStatus {
    DSTU_OK = 0,
    /// OS CSPRNG failure (`dstu_core::randombytes::RandomError`).
    DSTU_ERR_RANDOM = 1,
    /// AEAD/MAC authentication failed: wrong key, or tampered ciphertext/tag/nonce/header.
    DSTU_ERR_TAG_MISMATCH = 2,
    /// Input shorter than the minimum possible valid output (e.g. below `crypto_secretbox`'s
    /// nonce+tag overhead).
    DSTU_ERR_TRUNCATED = 3,
    /// An exact-match length requirement was violated (`crypto_secretstream` push/pull), or a
    /// required non-empty input was empty (a passphrase-file passphrase, T-269).
    DSTU_ERR_INVALID_LENGTH = 4,
    /// The caller-supplied output buffer's declared capacity is insufficient - checked before any
    /// crypto work runs, so a caller never gets a partial write.
    DSTU_ERR_BUFFER_TOO_SMALL = 5,
    /// `crypto_secretstream`: `tag_byte` isn't one of the four valid values.
    DSTU_ERR_UNKNOWN_TAG = 6,
    /// A `crypto_secretstream` push/pull state, or a Kupyna hasher, was already finalized - or a
    /// `crypto_secretstream` state's chunk counter is exhausted (after 2^64 - 1 chunks).
    DSTU_ERR_FINALIZED = 7,
    /// `dstu_selftest()`'s own known-answer self-check failed.
    DSTU_ERR_SELFTEST_FAILED = 8,
    /// `crypto_pwhash`'s internal Argon2/PHC-encoding failure - not expected in practice.
    DSTU_ERR_HASH_ERROR = 9,
    /// e.g. a DSTU 4145 signing-key scalar that is zero or greater than or equal to the curve
    /// order.
    DSTU_ERR_INVALID_KEY = 10,
    /// A required pointer argument was NULL (or NULL together with a nonzero declared length).
    DSTU_ERR_NULL_POINTER = 11,
    /// An internal panic was caught at the FFI boundary - should never happen in correct code. See
    /// this crate's top-level doc comment for why every exported function is wrapped in
    /// `catch_unwind`.
    DSTU_ERR_PANIC = 12,
    /// A sealed blob (`crypto_secretbox`, `crypto_box`, `crypto_box512`) starts with a format
    /// version byte this build does not read - written by an older or newer release, not tampered.
    DSTU_ERR_UNSUPPORTED_VERSION = 13,
    /// An integer argument that stands for one of this header's enum constants (a `DSTU_TAG_*` or
    /// `DSTU_PWHASH_*` value) is outside that enum's range, or an input and an output buffer overlap.
    DSTU_ERR_INVALID_ARGUMENT = 14,
    /// Stream file (T-284): a record declares more than `DSTU_SECRETSTREAM_CHUNK_BYTES` bytes.
    DSTU_ERR_CHUNK_TOO_LARGE = 15,
    /// Stream file: a non-final record is not exactly `DSTU_SECRETSTREAM_CHUNK_BYTES` long.
    DSTU_ERR_BAD_CHUNK_LENGTH = 16,
    /// Stream file: bytes follow the `Final` record.
    DSTU_ERR_TRAILING_DATA = 17,
    /// Passphrase file (T-269): the header names Argon2 costs other than the one preset the
    /// format uses - refused before Argon2 runs.
    DSTU_ERR_UNSUPPORTED_PARAMS = 18,
    /// Argon2 could not allocate its memory (256 MiB for `DSTU_PWHASH_MODERATE`).
    DSTU_ERR_OUT_OF_MEMORY = 19,
    /// Key line (T-348): the text is not a key line, or one that was mistyped, cut or edited.
    DSTU_ERR_BAD_KEY_LINE = 20,
    /// Key line: a valid line, of another kind than the caller asked for.
    DSTU_ERR_WRONG_KEY_KIND = 21,
}
