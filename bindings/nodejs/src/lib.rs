//! Node.js bindings for `dstu-core` (`docs/bindings-strategy.md` T-50, `docs/TASKS.md`'s Phase 3
//! "Language bindings" section). Not independently audited - see the root project's
//! `docs/SECURITY.md`/`docs/DECISIONS.md` for the full threat model and per-construction status.
//!
//! Step 2 of `docs/bindings-strategy.md`'s standard binding template: wraps the full `crypto_*`
//! surface, zero-config (`docs/DECISIONS.md` D-116 - no nonce/IV/mode parameter exposed to the
//! JS caller), one Rust module per `dstu_core::crypto_*` module plus [`self_test`] (step 1).
//! Keys/ciphertexts/tags cross the boundary as `Buffer`; failures throw a plain `Error` carrying
//! the underlying `dstu_core` error's message, or a caller-input `Error` for a mistake like a
//! wrong-length key (not a crypto failure). A more idiomatic `crypto_secretstream`
//! `stream.Transform` wrapper is deferred to step 3, matching `bindings/python`'s own split.

mod auth;
mod box384;
mod box512;
mod crypto_box;
mod generichash;
mod kdf;
mod key_line;
mod pwhash;
mod randombytes;
mod secretbox;
mod secretstream;
mod sign;
mod sign257;
mod sign431;
mod stream;
mod util;

pub use auth::*;
pub use box384::*;
pub use box512::*;
pub use crypto_box::*;
pub use generichash::*;
pub use kdf::*;
pub use key_line::*;
pub use pwhash::*;
pub use randombytes::*;
pub use secretbox::*;
pub use secretstream::*;
pub use sign::*;
pub use sign257::*;
pub use sign431::*;
pub use stream::*;

use napi_derive::napi;

/// Re-runs `dstu_core`'s official-vector self-check against this exact compiled build.
///
/// Throws naming which primitive(s) failed, if any - see `dstu_core::selftest` on the Rust side
/// for what this does and does not cover.
#[napi(js_name = "selfTest")]
pub fn self_test() -> util::Result<()> {
    dstu_core::selftest::run().map_err(|report| util::crypto(report.to_string()))
}

#[napi]
pub const PWHASH_INTERACTIVE: u8 = 0;
#[napi]
pub const PWHASH_MODERATE: u8 = 1;
#[napi]
pub const PWHASH_SENSITIVE: u8 = 2;

#[napi]
pub const SECRETSTREAM_TAG_MESSAGE: u8 = 0x00;
#[napi]
pub const SECRETSTREAM_TAG_PUSH: u8 = 0x01;
#[napi]
pub const SECRETSTREAM_TAG_REKEY: u8 = 0x02;
#[napi]
pub const SECRETSTREAM_TAG_FINAL: u8 = 0x03;

/// Classical (pre-quantum, generic-attack) security level of `crypto_sign`, in bits (T-334).
#[napi]
pub const SIGN_CLASSICAL_SECURITY_BITS: u32 = dstu_core::crypto_sign::CLASSICAL_SECURITY_BITS;
/// Classical (pre-quantum, generic-attack) security level of `crypto_sign257`, in bits (T-334).
#[napi]
pub const SIGN257_CLASSICAL_SECURITY_BITS: u32 = dstu_core::crypto_sign257::CLASSICAL_SECURITY_BITS;
/// Classical (pre-quantum, generic-attack) security level of `crypto_sign431`, in bits (T-334).
#[napi]
pub const SIGN431_CLASSICAL_SECURITY_BITS: u32 = dstu_core::crypto_sign431::CLASSICAL_SECURITY_BITS;
/// Classical (pre-quantum, generic-attack) security level of `crypto_box`, in bits (T-334).
#[napi]
pub const BOX_CLASSICAL_SECURITY_BITS: u32 = dstu_core::crypto_box::CLASSICAL_SECURITY_BITS;
/// Classical (pre-quantum, generic-attack) security level of `crypto_box384`, in bits (T-334).
#[napi]
pub const BOX384_CLASSICAL_SECURITY_BITS: u32 = dstu_core::crypto_box384::CLASSICAL_SECURITY_BITS;
/// Classical (pre-quantum, generic-attack) security level of `crypto_box512`, in bits (T-334).
#[napi]
pub const BOX512_CLASSICAL_SECURITY_BITS: u32 = dstu_core::crypto_box512::CLASSICAL_SECURITY_BITS;

#[napi]
pub const BOX_OPEN_STREAM_PREFIX_BYTES: u32 =
    dstu_core::crypto_box::OPEN_STREAM_PREFIX_BYTES as u32;
#[napi]
pub const BOX384_OPEN_STREAM_PREFIX_BYTES: u32 =
    dstu_core::crypto_box384::OPEN_STREAM_PREFIX_BYTES as u32;
#[napi]
pub const BOX512_OPEN_STREAM_PREFIX_BYTES: u32 =
    dstu_core::crypto_box512::OPEN_STREAM_PREFIX_BYTES as u32;
#[napi]
pub const PASSPHRASE_FILE_HEADER_BYTES: u32 =
    dstu_core::crypto_pwhash::passphrase_file::HEADER_BYTES as u32;
// T-335/D-276: the shared spec's size constants, from the core's own values.
#[napi]
pub const AUTH_KEY_BYTES: u32 = dstu_core::crypto_auth::KEY_BYTES as u32;
#[napi]
pub const AUTH_TAG_BYTES: u32 = dstu_core::crypto_auth::TAG_BYTES as u32;
#[napi]
pub const BOX_SECRET_KEY_BYTES: u32 = dstu_core::crypto_box::SECRET_KEY_BYTES as u32;
#[napi]
pub const BOX_PUBLIC_KEY_BYTES: u32 = dstu_core::crypto_box::PUBLIC_KEY_BYTES as u32;
#[napi]
pub const BOX_OPEN_MIN_OVERHEAD: u32 = dstu_core::crypto_box::OPEN_MIN_OVERHEAD as u32;
#[napi]
pub const BOX_SEAL_STREAM_PREFIX_BYTES: u32 =
    dstu_core::crypto_box::SEAL_STREAM_PREFIX_BYTES as u32;
#[napi]
pub const BOX384_SECRET_KEY_BYTES: u32 = dstu_core::crypto_box384::SECRET_KEY_BYTES as u32;
#[napi]
pub const BOX384_PUBLIC_KEY_BYTES: u32 = dstu_core::crypto_box384::PUBLIC_KEY_BYTES as u32;
#[napi]
pub const BOX384_OPEN_MIN_OVERHEAD: u32 = dstu_core::crypto_box384::OPEN_MIN_OVERHEAD as u32;
#[napi]
pub const BOX384_SEAL_STREAM_PREFIX_BYTES: u32 =
    dstu_core::crypto_box384::SEAL_STREAM_PREFIX_BYTES as u32;
#[napi]
pub const BOX512_SECRET_KEY_BYTES: u32 = dstu_core::crypto_box512::SECRET_KEY_BYTES as u32;
#[napi]
pub const BOX512_PUBLIC_KEY_BYTES: u32 = dstu_core::crypto_box512::PUBLIC_KEY_BYTES as u32;
#[napi]
pub const BOX512_OPEN_MIN_OVERHEAD: u32 = dstu_core::crypto_box512::OPEN_MIN_OVERHEAD as u32;
#[napi]
pub const BOX512_SEAL_STREAM_PREFIX_BYTES: u32 =
    dstu_core::crypto_box512::SEAL_STREAM_PREFIX_BYTES as u32;
#[napi]
pub const GENERICHASH256_BYTES: u32 = dstu_core::crypto_generichash::HASH256_BYTES as u32;
#[napi]
pub const GENERICHASH384_BYTES: u32 = dstu_core::crypto_generichash::HASH384_BYTES as u32;
#[napi]
pub const GENERICHASH512_BYTES: u32 = dstu_core::crypto_generichash::HASH512_BYTES as u32;
#[napi]
pub const KDF_KEY_BYTES: u32 = dstu_core::crypto_kdf::KEY_BYTES as u32;
#[napi]
pub const KDF_CONTEXT_BYTES: u32 = dstu_core::crypto_kdf::CONTEXT_BYTES as u32;
#[napi]
pub const KDF_SUBKEY_BYTES: u32 = dstu_core::crypto_kdf::SUBKEY_BYTES as u32;
#[napi]
pub const PWHASH_SALT_BYTES: u32 = dstu_core::crypto_pwhash::SALT_BYTES as u32;
#[napi]
pub const PWHASH_KEY_BYTES: u32 = dstu_core::crypto_pwhash::KEY_BYTES as u32;
#[napi]
pub const PWHASH_STR_BYTES: u32 = dstu_core::crypto_pwhash::STR_BYTES as u32;
#[napi]
pub const PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES: u32 =
    dstu_core::crypto_pwhash::passphrase_file::SEAL_STREAM_PREFIX_BYTES as u32;
#[napi]
pub const SECRETBOX_KEY_BYTES: u32 = dstu_core::crypto_secretbox::KEY_BYTES as u32;
#[napi]
pub const SECRETBOX_OVERHEAD: u32 = dstu_core::crypto_secretbox::OVERHEAD as u32;
#[napi]
pub const SECRETSTREAM_KEY_BYTES: u32 = dstu_core::crypto_secretstream::KEY_BYTES as u32;
#[napi]
pub const SECRETSTREAM_HEADER_BYTES: u32 = dstu_core::crypto_secretstream::HEADER_BYTES as u32;
#[napi]
pub const SECRETSTREAM_TAG_BYTES: u32 = dstu_core::crypto_secretstream::TAG_BYTES as u32;
#[napi]
pub const SECRETSTREAM_CHUNK_BYTES: u32 = dstu_core::crypto_secretstream::CHUNK_BYTES as u32;
#[napi]
pub const SECRETSTREAM_FILE_PREFIX_BYTES: u32 =
    dstu_core::crypto_secretstream::FILE_PREFIX_BYTES as u32;
#[napi]
pub const SECRETSTREAM_RECORD_OVERHEAD_BYTES: u32 =
    dstu_core::crypto_secretstream::RECORD_OVERHEAD_BYTES as u32;
#[napi]
pub const SECRETSTREAM_MAX_RECORD_BYTES: u32 =
    dstu_core::crypto_secretstream::MAX_RECORD_BYTES as u32;
#[napi]
pub const SIGN_PRIVATE_KEY_BYTES: u32 = dstu_core::crypto_sign::PRIVATE_KEY_BYTES as u32;
#[napi]
pub const SIGN_PUBLIC_KEY_BYTES: u32 = dstu_core::crypto_sign::PUBLIC_KEY_BYTES as u32;
#[napi]
pub const SIGN_SIGNATURE_BYTES: u32 = dstu_core::crypto_sign::SIGNATURE_BYTES as u32;
#[napi]
pub const SIGN_DIGEST_BYTES: u32 = dstu_core::crypto_sign::DIGEST_BYTES as u32;
#[napi]
pub const SIGN257_PRIVATE_KEY_BYTES: u32 = dstu_core::crypto_sign257::PRIVATE_KEY_BYTES as u32;
#[napi]
pub const SIGN257_PUBLIC_KEY_BYTES: u32 = dstu_core::crypto_sign257::PUBLIC_KEY_BYTES as u32;
#[napi]
pub const SIGN257_SIGNATURE_BYTES: u32 = dstu_core::crypto_sign257::SIGNATURE_BYTES as u32;
#[napi]
pub const SIGN257_DIGEST_BYTES: u32 = dstu_core::crypto_sign257::DIGEST_BYTES as u32;
#[napi]
pub const SIGN431_PRIVATE_KEY_BYTES: u32 = dstu_core::crypto_sign431::PRIVATE_KEY_BYTES as u32;
#[napi]
pub const SIGN431_PUBLIC_KEY_BYTES: u32 = dstu_core::crypto_sign431::PUBLIC_KEY_BYTES as u32;
#[napi]
pub const SIGN431_SIGNATURE_BYTES: u32 = dstu_core::crypto_sign431::SIGNATURE_BYTES as u32;
#[napi]
pub const SIGN431_DIGEST_BYTES: u32 = dstu_core::crypto_sign431::DIGEST_BYTES as u32;
#[napi]
pub const STREAM_KEY_BYTES: u32 = dstu_core::crypto_stream::KEY_BYTES as u32;
#[napi]
pub const STREAM_OVERHEAD: u32 = dstu_core::crypto_stream::OVERHEAD as u32;
