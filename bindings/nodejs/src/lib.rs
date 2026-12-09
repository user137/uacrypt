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
mod pwhash;
mod randombytes;
mod secretbox;
mod secretstream;
mod sign;
mod sign257;
mod stream;
mod util;

pub use auth::*;
pub use box384::*;
pub use box512::*;
pub use crypto_box::*;
pub use generichash::*;
pub use kdf::*;
pub use pwhash::*;
pub use randombytes::*;
pub use secretbox::*;
pub use secretstream::*;
pub use sign::*;
pub use sign257::*;
pub use stream::*;

use napi_derive::napi;

/// Re-runs `dstu_core`'s official-vector self-check against this exact compiled build.
///
/// Throws naming which primitive(s) failed, if any - see `dstu_core::selftest` on the Rust side
/// for what this does and does not cover.
#[napi(js_name = "selfTest")]
pub fn self_test() -> napi::Result<()> {
    dstu_core::selftest::run().map_err(|report| napi::Error::from_reason(report.to_string()))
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
pub const PWHASH_SALTBYTES: u32 = 16;
#[napi]
pub const PASSPHRASE_FILE_HEADER_BYTES: u32 = 28;
#[napi]
pub const BOX_OPEN_STREAM_PREFIX_BYTES: u32 = 129;
#[napi]
pub const BOX384_OPEN_STREAM_PREFIX_BYTES: u32 = 177;
#[napi]
pub const BOX512_OPEN_STREAM_PREFIX_BYTES: u32 = 257;

// The literals above are what napi can export as constants; tie them to the core's own values.
const _: () = assert!(
    PWHASH_SALTBYTES as usize == dstu_core::crypto_pwhash::SALT_BYTES
        && PASSPHRASE_FILE_HEADER_BYTES as usize
            == dstu_core::crypto_pwhash::passphrase_file::HEADER_BYTES
        && BOX_OPEN_STREAM_PREFIX_BYTES as usize == dstu_core::crypto_box::OPEN_STREAM_PREFIX_BYTES
        && BOX384_OPEN_STREAM_PREFIX_BYTES as usize
            == dstu_core::crypto_box384::OPEN_STREAM_PREFIX_BYTES
        && BOX512_OPEN_STREAM_PREFIX_BYTES as usize
            == dstu_core::crypto_box512::OPEN_STREAM_PREFIX_BYTES
);
