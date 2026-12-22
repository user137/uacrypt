//! PyO3 extension module for `dstu-core` (`docs/bindings-strategy.md` T-49, `docs/TASKS.md`'s
//! Phase 3 "Language bindings" section). Not independently audited - see the root project's
//! `docs/SECURITY.md`/`docs/DECISIONS.md` for the full threat model and per-construction status.
//!
//! This module is the compiled `_dstu_core` extension; `python/dstu_core/__init__.py` is the
//! public-facing pure-Python package a consumer actually imports.
//!
//! Step 2 of `docs/bindings-strategy.md`'s standard binding template: wraps the full `crypto_*`
//! surface, zero-config (`docs/DECISIONS.md` D-116 - no nonce/IV/mode parameter exposed to the
//! Python caller), one Rust module per `dstu_core::crypto_*` module plus [`self_test`] (step 1).
//! Keys/ciphertexts/tags cross the boundary as plain `bytes`; failures raise [`error::DstuError`]
//! (or the stdlib `ValueError` for a caller-input mistake like a wrong-length key, not a crypto
//! failure). A more idiomatic Python surface (context managers, a file-like
//! `crypto_secretstream` wrapper) is deferred to later steps.

mod auth;
mod box384;
mod box512;
mod crypto_box;
mod error;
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

use pyo3::prelude::*;

/// Re-runs `dstu_core`'s official-vector self-check against this exact compiled build.
///
/// Raises `DstuError` naming which primitive(s) failed, if any - see
/// `dstu_core::selftest` on the Rust side for what this does and does not cover.
#[pyfunction]
fn self_test() -> PyResult<()> {
    dstu_core::selftest::run().map_err(|report| error::DstuError::new_err(report.to_string()))
}

#[pymodule]
fn _dstu_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("DstuError", m.py().get_type::<error::DstuError>())?;
    m.add_function(wrap_pyfunction!(self_test, m)?)?;

    m.add_function(wrap_pyfunction!(secretbox::secretbox_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(secretbox::secretbox_seal, m)?)?;
    m.add_function(wrap_pyfunction!(secretbox::secretbox_open, m)?)?;

    m.add_function(wrap_pyfunction!(crypto_box::box_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_box::box_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_box::box_seal, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_box::box_open, m)?)?;

    m.add_function(wrap_pyfunction!(box384::box384_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(box384::box384_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(box384::box384_seal, m)?)?;
    m.add_function(wrap_pyfunction!(box384::box384_open, m)?)?;

    m.add_function(wrap_pyfunction!(box512::box512_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(box512::box512_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(box512::box512_seal, m)?)?;
    m.add_function(wrap_pyfunction!(box512::box512_open, m)?)?;

    m.add_function(wrap_pyfunction!(secretstream::secretstream_keygen, m)?)?;
    m.add_class::<secretstream::SecretStreamPushState>()?;
    m.add_class::<secretstream::SecretStreamPullState>()?;
    m.add_class::<secretstream::SecretStreamFileEncryptor>()?;
    m.add_class::<secretstream::SecretStreamFileDecryptor>()?;
    m.add("SECRETSTREAM_TAG_MESSAGE", 0x00u8)?;
    m.add("SECRETSTREAM_TAG_PUSH", 0x01u8)?;
    m.add("SECRETSTREAM_TAG_REKEY", 0x02u8)?;
    m.add("SECRETSTREAM_TAG_FINAL", 0x03u8)?;

    m.add_function(wrap_pyfunction!(auth::auth_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(auth::auth, m)?)?;
    m.add_function(wrap_pyfunction!(auth::auth_verify, m)?)?;

    m.add_function(wrap_pyfunction!(kdf::kdf_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(kdf::kdf_derive_subkey, m)?)?;

    m.add_function(wrap_pyfunction!(generichash::generichash_hash256, m)?)?;
    m.add_function(wrap_pyfunction!(generichash::generichash_hash384, m)?)?;
    m.add_function(wrap_pyfunction!(generichash::generichash_hash512, m)?)?;
    m.add_class::<generichash::Kupyna256Hasher>()?;
    m.add_class::<generichash::Kupyna384Hasher>()?;
    m.add_class::<generichash::Kupyna512Hasher>()?;

    m.add_function(wrap_pyfunction!(stream::stream_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(stream::stream_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(stream::stream_decrypt, m)?)?;

    m.add_function(wrap_pyfunction!(sign::sign_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(sign::sign_verifying_key, m)?)?;
    m.add_function(wrap_pyfunction!(sign::sign_message, m)?)?;
    m.add_function(wrap_pyfunction!(sign::sign_verify, m)?)?;
    m.add_function(wrap_pyfunction!(sign::sign_digest, m)?)?;
    m.add_function(wrap_pyfunction!(sign::sign_verify_digest, m)?)?;

    m.add_function(wrap_pyfunction!(sign257::sign257_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(sign257::sign257_verifying_key, m)?)?;
    m.add_function(wrap_pyfunction!(sign257::sign257_message, m)?)?;
    m.add_function(wrap_pyfunction!(sign257::sign257_verify, m)?)?;
    m.add_function(wrap_pyfunction!(sign257::sign257_digest, m)?)?;
    m.add_function(wrap_pyfunction!(sign257::sign257_verify_digest, m)?)?;
    m.add_function(wrap_pyfunction!(sign431::sign431_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(sign431::sign431_verifying_key, m)?)?;
    m.add_function(wrap_pyfunction!(sign431::sign431_message, m)?)?;
    m.add_function(wrap_pyfunction!(sign431::sign431_verify, m)?)?;
    m.add_function(wrap_pyfunction!(sign431::sign431_digest, m)?)?;
    m.add_function(wrap_pyfunction!(sign431::sign431_verify_digest, m)?)?;

    m.add_function(wrap_pyfunction!(key_line::key_line_encode, m)?)?;
    m.add_function(wrap_pyfunction!(key_line::key_line_decode, m)?)?;

    m.add_function(wrap_pyfunction!(pwhash::pwhash_hash_password, m)?)?;
    m.add_function(wrap_pyfunction!(pwhash::pwhash_verify_password, m)?)?;
    m.add_function(wrap_pyfunction!(pwhash::pwhash_derive_key, m)?)?;
    m.add("PWHASH_INTERACTIVE", 0u8)?;
    m.add("PWHASH_MODERATE", 1u8)?;
    m.add("PWHASH_SENSITIVE", 2u8)?;

    m.add_function(wrap_pyfunction!(randombytes::randombytes_buf, m)?)?;

    // T-335/D-276: every size constant of the shared spec, from the core's own value.
    m.add("AUTH_KEY_BYTES", dstu_core::crypto_auth::KEY_BYTES)?;
    m.add("AUTH_TAG_BYTES", dstu_core::crypto_auth::TAG_BYTES)?;
    m.add(
        "BOX_SECRET_KEY_BYTES",
        dstu_core::crypto_box::SECRET_KEY_BYTES,
    )?;
    m.add(
        "BOX_PUBLIC_KEY_BYTES",
        dstu_core::crypto_box::PUBLIC_KEY_BYTES,
    )?;
    m.add(
        "BOX_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_box::CLASSICAL_SECURITY_BITS,
    )?;
    m.add(
        "BOX_OPEN_MIN_OVERHEAD",
        dstu_core::crypto_box::OPEN_MIN_OVERHEAD,
    )?;
    m.add(
        "BOX_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box::SEAL_STREAM_PREFIX_BYTES,
    )?;
    m.add(
        "BOX_OPEN_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box::OPEN_STREAM_PREFIX_BYTES,
    )?;
    m.add(
        "BOX384_SECRET_KEY_BYTES",
        dstu_core::crypto_box384::SECRET_KEY_BYTES,
    )?;
    m.add(
        "BOX384_PUBLIC_KEY_BYTES",
        dstu_core::crypto_box384::PUBLIC_KEY_BYTES,
    )?;
    m.add(
        "BOX384_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_box384::CLASSICAL_SECURITY_BITS,
    )?;
    m.add(
        "BOX384_OPEN_MIN_OVERHEAD",
        dstu_core::crypto_box384::OPEN_MIN_OVERHEAD,
    )?;
    m.add(
        "BOX384_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box384::SEAL_STREAM_PREFIX_BYTES,
    )?;
    m.add(
        "BOX384_OPEN_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box384::OPEN_STREAM_PREFIX_BYTES,
    )?;
    m.add(
        "BOX512_SECRET_KEY_BYTES",
        dstu_core::crypto_box512::SECRET_KEY_BYTES,
    )?;
    m.add(
        "BOX512_PUBLIC_KEY_BYTES",
        dstu_core::crypto_box512::PUBLIC_KEY_BYTES,
    )?;
    m.add(
        "BOX512_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_box512::CLASSICAL_SECURITY_BITS,
    )?;
    m.add(
        "BOX512_OPEN_MIN_OVERHEAD",
        dstu_core::crypto_box512::OPEN_MIN_OVERHEAD,
    )?;
    m.add(
        "BOX512_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box512::SEAL_STREAM_PREFIX_BYTES,
    )?;
    m.add(
        "BOX512_OPEN_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box512::OPEN_STREAM_PREFIX_BYTES,
    )?;
    m.add(
        "GENERICHASH256_BYTES",
        dstu_core::crypto_generichash::HASH256_BYTES,
    )?;
    m.add(
        "GENERICHASH384_BYTES",
        dstu_core::crypto_generichash::HASH384_BYTES,
    )?;
    m.add(
        "GENERICHASH512_BYTES",
        dstu_core::crypto_generichash::HASH512_BYTES,
    )?;
    m.add("KDF_KEY_BYTES", dstu_core::crypto_kdf::KEY_BYTES)?;
    m.add("KDF_CONTEXT_BYTES", dstu_core::crypto_kdf::CONTEXT_BYTES)?;
    m.add("KDF_SUBKEY_BYTES", dstu_core::crypto_kdf::SUBKEY_BYTES)?;
    m.add("PWHASH_SALT_BYTES", dstu_core::crypto_pwhash::SALT_BYTES)?;
    m.add("PWHASH_KEY_BYTES", dstu_core::crypto_pwhash::KEY_BYTES)?;
    m.add("PWHASH_STR_BYTES", dstu_core::crypto_pwhash::STR_BYTES)?;
    m.add(
        "PASSPHRASE_FILE_HEADER_BYTES",
        dstu_core::crypto_pwhash::passphrase_file::HEADER_BYTES,
    )?;
    m.add(
        "PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_pwhash::passphrase_file::SEAL_STREAM_PREFIX_BYTES,
    )?;
    m.add(
        "SECRETBOX_KEY_BYTES",
        dstu_core::crypto_secretbox::KEY_BYTES,
    )?;
    m.add("SECRETBOX_OVERHEAD", dstu_core::crypto_secretbox::OVERHEAD)?;
    m.add(
        "SECRETSTREAM_KEY_BYTES",
        dstu_core::crypto_secretstream::KEY_BYTES,
    )?;
    m.add(
        "SECRETSTREAM_HEADER_BYTES",
        dstu_core::crypto_secretstream::HEADER_BYTES,
    )?;
    m.add(
        "SECRETSTREAM_TAG_BYTES",
        dstu_core::crypto_secretstream::TAG_BYTES,
    )?;
    m.add(
        "SECRETSTREAM_CHUNK_BYTES",
        dstu_core::crypto_secretstream::CHUNK_BYTES,
    )?;
    m.add(
        "SECRETSTREAM_FILE_PREFIX_BYTES",
        dstu_core::crypto_secretstream::FILE_PREFIX_BYTES,
    )?;
    m.add(
        "SECRETSTREAM_RECORD_OVERHEAD_BYTES",
        dstu_core::crypto_secretstream::RECORD_OVERHEAD_BYTES,
    )?;
    m.add(
        "SECRETSTREAM_MAX_RECORD_BYTES",
        dstu_core::crypto_secretstream::MAX_RECORD_BYTES,
    )?;
    m.add(
        "SIGN_PRIVATE_KEY_BYTES",
        dstu_core::crypto_sign::PRIVATE_KEY_BYTES,
    )?;
    m.add(
        "SIGN_PUBLIC_KEY_BYTES",
        dstu_core::crypto_sign::PUBLIC_KEY_BYTES,
    )?;
    m.add(
        "SIGN_SIGNATURE_BYTES",
        dstu_core::crypto_sign::SIGNATURE_BYTES,
    )?;
    m.add("SIGN_DIGEST_BYTES", dstu_core::crypto_sign::DIGEST_BYTES)?;
    m.add(
        "SIGN_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_sign::CLASSICAL_SECURITY_BITS,
    )?;
    m.add(
        "SIGN257_PRIVATE_KEY_BYTES",
        dstu_core::crypto_sign257::PRIVATE_KEY_BYTES,
    )?;
    m.add(
        "SIGN257_PUBLIC_KEY_BYTES",
        dstu_core::crypto_sign257::PUBLIC_KEY_BYTES,
    )?;
    m.add(
        "SIGN257_SIGNATURE_BYTES",
        dstu_core::crypto_sign257::SIGNATURE_BYTES,
    )?;
    m.add(
        "SIGN257_DIGEST_BYTES",
        dstu_core::crypto_sign257::DIGEST_BYTES,
    )?;
    m.add(
        "SIGN257_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_sign257::CLASSICAL_SECURITY_BITS,
    )?;
    m.add(
        "SIGN431_PRIVATE_KEY_BYTES",
        dstu_core::crypto_sign431::PRIVATE_KEY_BYTES,
    )?;
    m.add(
        "SIGN431_PUBLIC_KEY_BYTES",
        dstu_core::crypto_sign431::PUBLIC_KEY_BYTES,
    )?;
    m.add(
        "SIGN431_SIGNATURE_BYTES",
        dstu_core::crypto_sign431::SIGNATURE_BYTES,
    )?;
    m.add(
        "SIGN431_DIGEST_BYTES",
        dstu_core::crypto_sign431::DIGEST_BYTES,
    )?;
    m.add(
        "SIGN431_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_sign431::CLASSICAL_SECURITY_BITS,
    )?;
    m.add("STREAM_KEY_BYTES", dstu_core::crypto_stream::KEY_BYTES)?;
    m.add("STREAM_OVERHEAD", dstu_core::crypto_stream::OVERHEAD)?;

    Ok(())
}
