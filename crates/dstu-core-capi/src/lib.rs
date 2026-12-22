//! C ABI for `dstu-core` (`docs/bindings-strategy.md` T-158, `docs/DECISIONS.md` D-119/D-148) -
//! the foundation binding C++/.NET/Java(-via-JNI)/Go consume next, via the generated
//! `include/dstu_core.h` header (`cargo xtask capi` regenerates it into a temp path and diffs
//! against the committed copy, D-148 point 2 - `cbindgen` is invoked from `xtask`, never added as
//! a build-dependency of this crate itself).
//!
//! **Pre-release and provisional, same status as `dstu-core` itself** - see that crate's own
//! top-level doc comment and `docs/SECURITY.md`/`docs/DECISIONS.md` for the full threat model and
//! per-construction status. This crate adds no new cryptographic logic of its own, only a C-ABI
//! shape over already-implemented primitives.
//!
//! # Conventions (D-148)
//!
//! - Every exported symbol uses the `dstu_`/`Dstu` prefix, not `dstu_core_` (D-148 point 1 - a
//!   different choice than the PHP binding's own `dstu_core_*`, `ext-sodium`-modeled naming;
//!   the two bindings had independent reasons to land on different prefixes).
//! - A fallible constructor is `DstuStatus dstu_xxx(..., DstuXxx **out)` (only writes `*out` on
//!   `DSTU_OK`); an infallible constructor returns `DstuXxx *` directly (never NULL for a correct
//!   call - a NULL input is a documented misuse-case exception, see each such function's own doc
//!   comment); an infallible operation with a fixed-size output is `void dstu_xxx(..., out)`; a
//!   fallible one is `DstuStatus dstu_xxx(..., out)`; a `verify`-shaped function mirroring a Rust
//!   `bool` return (`crypto_sign`'s `verify`/`verify_digest`) returns plain `bool`, not
//!   `DstuStatus` - a signature either verifies or it doesn't, that is the actual answer, not an
//!   error condition (`crypto_auth`'s own `verify` is the one exception, kept as `DstuStatus`
//!   since tag mismatch already is its only failure mode).
//! - **Output-buffer convention (D-148 point 3): caller-allocates, this library never allocates
//!   or frees a Rust-owned buffer C could free with `free()`.** A variable-length output
//!   (`crypto_secretbox`/`crypto_stream`'s sealed blobs) takes an explicit `_cap` parameter,
//!   checked against the exact required length *before* any crypto work runs -
//!   `DSTU_ERR_BUFFER_TOO_SMALL` if insufficient, never a partial write.
//! - **Opaque handles** (`DstuAuthKey`, `DstuSecretboxKey`, `DstuPushState`, ...) are real,
//!   non-`repr(C)` Rust structs wrapping the corresponding `dstu_core::crypto_*` type, only ever
//!   crossing this boundary as `*mut`/`*const` via `Box::into_raw`/`Box::from_raw`. Every
//!   `dstu_*_free` is exactly `drop(Box::from_raw(ptr))` (NULL is a no-op, matching `free()`'s own
//!   convention) - the wrapped types' existing `Zeroize`-on-`Drop` impls fire automatically, no
//!   separate zeroize call needed in this layer. The one gap those `Drop` impls cannot reach: a
//!   function that copies secret bytes *out* into a caller-owned buffer (`dstu_sign_key_bytes`)
//!   leaves that copy for the caller to wipe - see [`dstu_memzero`] (libsodium's `sodium_memzero`
//!   equivalent).
//! - **Every exported function body is wrapped in `catch_unwind`** (`util::guard_status`/
//!   `guard_ptr`/`guard_bool`/`guard_void`): an unwind crossing an `extern "C"` boundary aborts
//!   the caller's whole process outright since Rust 1.81, so this converts a hypothetical internal
//!   panic into `DstuStatus::DSTU_ERR_PANIC` (or a documented safe default - NULL/`false`/no-op -
//!   for a function with no `DstuStatus` channel) instead. This should never actually fire in
//!   correct code.
//! - **Null/zero-length hygiene**: every `(ptr, len)` pair branches to an empty slice for
//!   `len == 0` without ever calling `slice::from_raw_parts[_mut]` on a null pointer (`util::
//!   slice_from_raw`/`slice_from_raw_mut`) - that call is itself UB regardless of `len`. A NULL
//!   pointer for any *required* argument (a handle, or a `(ptr, len)` pair with `len > 0`) is
//!   rejected with `DSTU_ERR_NULL_POINTER` before dereferencing anything, wherever a `DstuStatus`
//!   channel exists to report it through.
//!
//! Full API surface (every exported function/type/constant) is specified in the implementation
//! itself and the generated header, not duplicated here - see `docs/DECISIONS.md` D-148 for the
//! design forks this crate resolves, and each module below for its own function-level detail.

pub mod auth;
pub mod box384;
pub mod box512;
pub mod crypto_box;
pub mod error;
pub mod generichash;
pub mod kdf;
pub mod key_line;
pub mod pwhash;
pub mod randombytes;
pub mod secretbox;
pub mod secretstream;
pub mod selftest;
pub mod sign;
pub mod sign257;
pub mod sign431;
pub mod stream;
mod util;

// T-335/D-276: every size constant above is a literal for cbindgen; each must equal the core's own.
const _: () = {
    assert!(auth::DSTU_AUTH_KEY_BYTES as u64 == dstu_core::crypto_auth::KEY_BYTES as u64);
    assert!(auth::DSTU_AUTH_TAG_BYTES as u64 == dstu_core::crypto_auth::TAG_BYTES as u64);
    assert!(
        crypto_box::DSTU_BOX_SECRETKEY_BYTES as u64
            == dstu_core::crypto_box::SECRET_KEY_BYTES as u64
    );
    assert!(
        crypto_box::DSTU_BOX_PUBLICKEY_BYTES as u64
            == dstu_core::crypto_box::PUBLIC_KEY_BYTES as u64
    );
    assert!(
        crypto_box::DSTU_BOX_CLASSICAL_SECURITY_BITS as u64
            == dstu_core::crypto_box::CLASSICAL_SECURITY_BITS as u64
    );
    assert!(
        crypto_box::DSTU_BOX_OPEN_MIN_OVERHEAD as u64
            == dstu_core::crypto_box::OPEN_MIN_OVERHEAD as u64
    );
    assert!(
        crypto_box::DSTU_BOX_SEAL_STREAM_PREFIX_BYTES as u64
            == dstu_core::crypto_box::SEAL_STREAM_PREFIX_BYTES as u64
    );
    assert!(
        crypto_box::DSTU_BOX_OPEN_STREAM_PREFIX_BYTES as u64
            == dstu_core::crypto_box::OPEN_STREAM_PREFIX_BYTES as u64
    );
    assert!(
        box384::DSTU_BOX384_SECRETKEY_BYTES as u64
            == dstu_core::crypto_box384::SECRET_KEY_BYTES as u64
    );
    assert!(
        box384::DSTU_BOX384_PUBLICKEY_BYTES as u64
            == dstu_core::crypto_box384::PUBLIC_KEY_BYTES as u64
    );
    assert!(
        box384::DSTU_BOX384_CLASSICAL_SECURITY_BITS as u64
            == dstu_core::crypto_box384::CLASSICAL_SECURITY_BITS as u64
    );
    assert!(
        box384::DSTU_BOX384_OPEN_MIN_OVERHEAD as u64
            == dstu_core::crypto_box384::OPEN_MIN_OVERHEAD as u64
    );
    assert!(
        box384::DSTU_BOX384_SEAL_STREAM_PREFIX_BYTES as u64
            == dstu_core::crypto_box384::SEAL_STREAM_PREFIX_BYTES as u64
    );
    assert!(
        box384::DSTU_BOX384_OPEN_STREAM_PREFIX_BYTES as u64
            == dstu_core::crypto_box384::OPEN_STREAM_PREFIX_BYTES as u64
    );
    assert!(
        box512::DSTU_BOX512_SECRETKEY_BYTES as u64
            == dstu_core::crypto_box512::SECRET_KEY_BYTES as u64
    );
    assert!(
        box512::DSTU_BOX512_PUBLICKEY_BYTES as u64
            == dstu_core::crypto_box512::PUBLIC_KEY_BYTES as u64
    );
    assert!(
        box512::DSTU_BOX512_CLASSICAL_SECURITY_BITS as u64
            == dstu_core::crypto_box512::CLASSICAL_SECURITY_BITS as u64
    );
    assert!(
        box512::DSTU_BOX512_OPEN_MIN_OVERHEAD as u64
            == dstu_core::crypto_box512::OPEN_MIN_OVERHEAD as u64
    );
    assert!(
        box512::DSTU_BOX512_SEAL_STREAM_PREFIX_BYTES as u64
            == dstu_core::crypto_box512::SEAL_STREAM_PREFIX_BYTES as u64
    );
    assert!(
        box512::DSTU_BOX512_OPEN_STREAM_PREFIX_BYTES as u64
            == dstu_core::crypto_box512::OPEN_STREAM_PREFIX_BYTES as u64
    );
    assert!(
        generichash::DSTU_GENERICHASH_256_BYTES as u64
            == dstu_core::crypto_generichash::HASH256_BYTES as u64
    );
    assert!(
        generichash::DSTU_GENERICHASH_384_BYTES as u64
            == dstu_core::crypto_generichash::HASH384_BYTES as u64
    );
    assert!(
        generichash::DSTU_GENERICHASH_512_BYTES as u64
            == dstu_core::crypto_generichash::HASH512_BYTES as u64
    );
    assert!(kdf::DSTU_KDF_KEY_BYTES as u64 == dstu_core::crypto_kdf::KEY_BYTES as u64);
    assert!(kdf::DSTU_KDF_CONTEXT_BYTES as u64 == dstu_core::crypto_kdf::CONTEXT_BYTES as u64);
    assert!(kdf::DSTU_KDF_SUBKEY_BYTES as u64 == dstu_core::crypto_kdf::SUBKEY_BYTES as u64);
    assert!(pwhash::DSTU_PWHASH_SALTBYTES as u64 == dstu_core::crypto_pwhash::SALT_BYTES as u64);
    assert!(pwhash::DSTU_PWHASH_KEYBYTES as u64 == dstu_core::crypto_pwhash::KEY_BYTES as u64);
    assert!(pwhash::DSTU_PWHASH_STRBYTES as u64 == dstu_core::crypto_pwhash::STR_BYTES as u64);
    assert!(
        pwhash::DSTU_PASSPHRASE_FILE_HEADER_BYTES as u64
            == dstu_core::crypto_pwhash::passphrase_file::HEADER_BYTES as u64
    );
    assert!(
        pwhash::DSTU_PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES as u64
            == dstu_core::crypto_pwhash::passphrase_file::SEAL_STREAM_PREFIX_BYTES as u64
    );
    assert!(
        secretbox::DSTU_SECRETBOX_KEY_BYTES as u64 == dstu_core::crypto_secretbox::KEY_BYTES as u64
    );
    assert!(
        secretbox::DSTU_SECRETBOX_OVERHEAD as u64 == dstu_core::crypto_secretbox::OVERHEAD as u64
    );
    assert!(
        secretstream::DSTU_SECRETSTREAM_KEY_BYTES as u64
            == dstu_core::crypto_secretstream::KEY_BYTES as u64
    );
    assert!(
        secretstream::DSTU_SECRETSTREAM_HEADER_BYTES as u64
            == dstu_core::crypto_secretstream::HEADER_BYTES as u64
    );
    assert!(
        secretstream::DSTU_SECRETSTREAM_TAG_BYTES as u64
            == dstu_core::crypto_secretstream::TAG_BYTES as u64
    );
    assert!(
        secretstream::DSTU_SECRETSTREAM_CHUNK_BYTES as u64
            == dstu_core::crypto_secretstream::CHUNK_BYTES as u64
    );
    assert!(
        secretstream::DSTU_SECRETSTREAM_FILE_PREFIX_BYTES as u64
            == dstu_core::crypto_secretstream::FILE_PREFIX_BYTES as u64
    );
    assert!(
        secretstream::DSTU_SECRETSTREAM_RECORD_OVERHEAD_BYTES as u64
            == dstu_core::crypto_secretstream::RECORD_OVERHEAD_BYTES as u64
    );
    assert!(
        secretstream::DSTU_SECRETSTREAM_MAX_RECORD_BYTES as u64
            == dstu_core::crypto_secretstream::MAX_RECORD_BYTES as u64
    );
    assert!(
        sign::DSTU_SIGN_PRIVATE_KEY_BYTES as u64
            == dstu_core::crypto_sign::PRIVATE_KEY_BYTES as u64
    );
    assert!(
        sign::DSTU_SIGN_PUBLIC_KEY_BYTES as u64 == dstu_core::crypto_sign::PUBLIC_KEY_BYTES as u64
    );
    assert!(
        sign::DSTU_SIGN_SIGNATURE_BYTES as u64 == dstu_core::crypto_sign::SIGNATURE_BYTES as u64
    );
    assert!(sign::DSTU_SIGN_DIGEST_BYTES as u64 == dstu_core::crypto_sign::DIGEST_BYTES as u64);
    assert!(
        sign::DSTU_SIGN_CLASSICAL_SECURITY_BITS as u64
            == dstu_core::crypto_sign::CLASSICAL_SECURITY_BITS as u64
    );
    assert!(
        sign257::DSTU_SIGN257_PRIVATE_KEY_BYTES as u64
            == dstu_core::crypto_sign257::PRIVATE_KEY_BYTES as u64
    );
    assert!(
        sign257::DSTU_SIGN257_PUBLIC_KEY_BYTES as u64
            == dstu_core::crypto_sign257::PUBLIC_KEY_BYTES as u64
    );
    assert!(
        sign257::DSTU_SIGN257_SIGNATURE_BYTES as u64
            == dstu_core::crypto_sign257::SIGNATURE_BYTES as u64
    );
    assert!(
        sign257::DSTU_SIGN257_DIGEST_BYTES as u64 == dstu_core::crypto_sign257::DIGEST_BYTES as u64
    );
    assert!(
        sign257::DSTU_SIGN257_CLASSICAL_SECURITY_BITS as u64
            == dstu_core::crypto_sign257::CLASSICAL_SECURITY_BITS as u64
    );
    assert!(
        sign431::DSTU_SIGN431_PRIVATE_KEY_BYTES as u64
            == dstu_core::crypto_sign431::PRIVATE_KEY_BYTES as u64
    );
    assert!(
        sign431::DSTU_SIGN431_PUBLIC_KEY_BYTES as u64
            == dstu_core::crypto_sign431::PUBLIC_KEY_BYTES as u64
    );
    assert!(
        sign431::DSTU_SIGN431_SIGNATURE_BYTES as u64
            == dstu_core::crypto_sign431::SIGNATURE_BYTES as u64
    );
    assert!(
        sign431::DSTU_SIGN431_DIGEST_BYTES as u64 == dstu_core::crypto_sign431::DIGEST_BYTES as u64
    );
    assert!(
        sign431::DSTU_SIGN431_CLASSICAL_SECURITY_BITS as u64
            == dstu_core::crypto_sign431::CLASSICAL_SECURITY_BITS as u64
    );
    assert!(stream::DSTU_STREAM_KEY_BYTES as u64 == dstu_core::crypto_stream::KEY_BYTES as u64);
    assert!(stream::DSTU_STREAM_OVERHEAD as u64 == dstu_core::crypto_stream::OVERHEAD as u64);
};

pub use error::DstuStatus;
pub use util::dstu_memzero;
