//! `dstu_core_rb` - Ruby bindings for `dstu-core` via `magnus`/`rb_sys`. Flat function-per-module
//! naming (`DstuCore.secretbox_seal`, etc.), one Rust module per `dstu_core::crypto_*` module plus
//! [`self_test`] (step 1). Keys/ciphertexts/tags cross the boundary as plain `String` (binary);
//! failures raise `DstuCore::Error` (or Ruby's own `ArgumentError` for a caller-input mistake like
//! a wrong-length key, not a crypto failure). Ruby's own `snake_case` convention needs no
//! per-function casing override, unlike Node's `js_name` requirement (D-126) - method names pass
//! through as written. A more idiomatic Ruby surface (an `IO`-like `crypto_secretstream` wrapper)
//! is deferred to a later step.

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

use magnus::{function, prelude::*, Error, Ruby};

/// See `dstu_core::selftest` on the Rust side for what this does and does not cover.
fn self_test() -> Result<(), Error> {
    let ruby = Ruby::get().expect("must be called from a Ruby thread");
    dstu_core::selftest::run()
        .map_err(|report| Error::new(error::dstu_error(&ruby), report.to_string()))
}

#[magnus::init]
fn init(ruby: &Ruby) -> Result<(), Error> {
    let module = ruby.define_module("DstuCore")?;
    error::force(ruby);

    module.define_singleton_method("self_test", function!(self_test, 0))?;

    module.define_singleton_method(
        "secretbox_keygen",
        function!(secretbox::secretbox_keygen, 0),
    )?;
    module.define_singleton_method("secretbox_seal", function!(secretbox::secretbox_seal, 2))?;
    module.define_singleton_method("secretbox_open", function!(secretbox::secretbox_open, 2))?;

    module.define_singleton_method("box_keygen", function!(crypto_box::box_keygen, 0))?;
    module.define_singleton_method("box_public_key", function!(crypto_box::box_public_key, 1))?;
    module.define_singleton_method("box_seal", function!(crypto_box::box_seal, 2))?;
    module.define_singleton_method("box_open", function!(crypto_box::box_open, 2))?;

    module.define_singleton_method("box384_keygen", function!(box384::box384_keygen, 0))?;
    module.define_singleton_method("box384_public_key", function!(box384::box384_public_key, 1))?;
    module.define_singleton_method("box384_seal", function!(box384::box384_seal, 2))?;
    module.define_singleton_method("box384_open", function!(box384::box384_open, 2))?;
    module.define_singleton_method("box512_keygen", function!(box512::box512_keygen, 0))?;
    module.define_singleton_method("box512_public_key", function!(box512::box512_public_key, 1))?;
    module.define_singleton_method("box512_seal", function!(box512::box512_seal, 2))?;
    module.define_singleton_method("box512_open", function!(box512::box512_open, 2))?;

    module.define_singleton_method("sign_keygen", function!(sign::sign_keygen, 0))?;
    module.define_singleton_method("sign_verifying_key", function!(sign::sign_verifying_key, 1))?;
    module.define_singleton_method("sign_message", function!(sign::sign_message, 2))?;
    module.define_singleton_method("sign_verify", function!(sign::sign_verify, 3))?;
    module.define_singleton_method("sign_digest", function!(sign::sign_digest, 2))?;
    module.define_singleton_method("sign_verify_digest", function!(sign::sign_verify_digest, 3))?;

    module.define_singleton_method("sign257_keygen", function!(sign257::sign257_keygen, 0))?;
    module.define_singleton_method(
        "sign257_verifying_key",
        function!(sign257::sign257_verifying_key, 1),
    )?;
    module.define_singleton_method("sign257_message", function!(sign257::sign257_message, 2))?;
    module.define_singleton_method("sign257_verify", function!(sign257::sign257_verify, 3))?;
    module.define_singleton_method("sign257_digest", function!(sign257::sign257_digest, 2))?;
    module.define_singleton_method(
        "sign257_verify_digest",
        function!(sign257::sign257_verify_digest, 3),
    )?;
    module.define_singleton_method("sign431_keygen", function!(sign431::sign431_keygen, 0))?;
    module.define_singleton_method(
        "sign431_verifying_key",
        function!(sign431::sign431_verifying_key, 1),
    )?;
    module.define_singleton_method("sign431_message", function!(sign431::sign431_message, 2))?;
    module.define_singleton_method("sign431_verify", function!(sign431::sign431_verify, 3))?;
    module.define_singleton_method("sign431_digest", function!(sign431::sign431_digest, 2))?;
    module.define_singleton_method(
        "sign431_verify_digest",
        function!(sign431::sign431_verify_digest, 3),
    )?;

    module.define_singleton_method("auth_keygen", function!(auth::auth_keygen, 0))?;
    module.define_singleton_method("auth", function!(auth::auth, 2))?;
    module.define_singleton_method("auth_verify", function!(auth::auth_verify, 3))?;

    module.define_singleton_method("kdf_keygen", function!(kdf::kdf_keygen, 0))?;
    module.define_singleton_method("kdf_derive_subkey", function!(kdf::kdf_derive_subkey, 3))?;

    generichash::init(ruby, module)?;

    module.define_singleton_method("stream_keygen", function!(stream::stream_keygen, 0))?;
    module.define_singleton_method("stream_encrypt", function!(stream::stream_encrypt, 2))?;
    module.define_singleton_method("stream_decrypt", function!(stream::stream_decrypt, 2))?;

    module.define_singleton_method("key_line_encode", function!(key_line::key_line_encode, 2))?;
    module.define_singleton_method("key_line_decode", function!(key_line::key_line_decode, 2))?;
    module.define_singleton_method(
        "pwhash_hash_password",
        function!(pwhash::pwhash_hash_password, 2),
    )?;
    module.define_singleton_method(
        "pwhash_verify_password",
        function!(pwhash::pwhash_verify_password, 2),
    )?;
    module.define_singleton_method("pwhash_derive_key", function!(pwhash::pwhash_derive_key, 3))?;
    module.const_set("PWHASH_INTERACTIVE", 0u8)?;
    module.const_set("PWHASH_MODERATE", 1u8)?;
    module.const_set("PWHASH_SENSITIVE", 2u8)?;

    module.define_singleton_method(
        "randombytes_buf",
        function!(randombytes::randombytes_buf, 1),
    )?;

    secretstream::init(ruby, module)?;
    module.const_set("SECRETSTREAM_TAG_MESSAGE", 0x00u8)?;
    module.const_set("SECRETSTREAM_TAG_PUSH", 0x01u8)?;
    module.const_set("SECRETSTREAM_TAG_REKEY", 0x02u8)?;
    module.const_set("SECRETSTREAM_TAG_FINAL", 0x03u8)?;

    // T-335/D-276: every size constant of the shared spec, from the core's own value.
    module.const_set("AUTH_KEY_BYTES", dstu_core::crypto_auth::KEY_BYTES)?;
    module.const_set("AUTH_TAG_BYTES", dstu_core::crypto_auth::TAG_BYTES)?;
    module.const_set(
        "BOX_SECRET_KEY_BYTES",
        dstu_core::crypto_box::SECRET_KEY_BYTES,
    )?;
    module.const_set(
        "BOX_PUBLIC_KEY_BYTES",
        dstu_core::crypto_box::PUBLIC_KEY_BYTES,
    )?;
    module.const_set(
        "BOX_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_box::CLASSICAL_SECURITY_BITS,
    )?;
    module.const_set(
        "BOX_OPEN_MIN_OVERHEAD",
        dstu_core::crypto_box::OPEN_MIN_OVERHEAD,
    )?;
    module.const_set(
        "BOX_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box::SEAL_STREAM_PREFIX_BYTES,
    )?;
    module.const_set(
        "BOX_OPEN_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box::OPEN_STREAM_PREFIX_BYTES,
    )?;
    module.const_set(
        "BOX384_SECRET_KEY_BYTES",
        dstu_core::crypto_box384::SECRET_KEY_BYTES,
    )?;
    module.const_set(
        "BOX384_PUBLIC_KEY_BYTES",
        dstu_core::crypto_box384::PUBLIC_KEY_BYTES,
    )?;
    module.const_set(
        "BOX384_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_box384::CLASSICAL_SECURITY_BITS,
    )?;
    module.const_set(
        "BOX384_OPEN_MIN_OVERHEAD",
        dstu_core::crypto_box384::OPEN_MIN_OVERHEAD,
    )?;
    module.const_set(
        "BOX384_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box384::SEAL_STREAM_PREFIX_BYTES,
    )?;
    module.const_set(
        "BOX384_OPEN_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box384::OPEN_STREAM_PREFIX_BYTES,
    )?;
    module.const_set(
        "BOX512_SECRET_KEY_BYTES",
        dstu_core::crypto_box512::SECRET_KEY_BYTES,
    )?;
    module.const_set(
        "BOX512_PUBLIC_KEY_BYTES",
        dstu_core::crypto_box512::PUBLIC_KEY_BYTES,
    )?;
    module.const_set(
        "BOX512_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_box512::CLASSICAL_SECURITY_BITS,
    )?;
    module.const_set(
        "BOX512_OPEN_MIN_OVERHEAD",
        dstu_core::crypto_box512::OPEN_MIN_OVERHEAD,
    )?;
    module.const_set(
        "BOX512_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box512::SEAL_STREAM_PREFIX_BYTES,
    )?;
    module.const_set(
        "BOX512_OPEN_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box512::OPEN_STREAM_PREFIX_BYTES,
    )?;
    module.const_set(
        "GENERICHASH256_BYTES",
        dstu_core::crypto_generichash::HASH256_BYTES,
    )?;
    module.const_set(
        "GENERICHASH384_BYTES",
        dstu_core::crypto_generichash::HASH384_BYTES,
    )?;
    module.const_set(
        "GENERICHASH512_BYTES",
        dstu_core::crypto_generichash::HASH512_BYTES,
    )?;
    module.const_set("KDF_KEY_BYTES", dstu_core::crypto_kdf::KEY_BYTES)?;
    module.const_set("KDF_CONTEXT_BYTES", dstu_core::crypto_kdf::CONTEXT_BYTES)?;
    module.const_set("KDF_SUBKEY_BYTES", dstu_core::crypto_kdf::SUBKEY_BYTES)?;
    module.const_set("PWHASH_SALT_BYTES", dstu_core::crypto_pwhash::SALT_BYTES)?;
    module.const_set("PWHASH_KEY_BYTES", dstu_core::crypto_pwhash::KEY_BYTES)?;
    module.const_set("PWHASH_STR_BYTES", dstu_core::crypto_pwhash::STR_BYTES)?;
    module.const_set(
        "PASSPHRASE_FILE_HEADER_BYTES",
        dstu_core::crypto_pwhash::passphrase_file::HEADER_BYTES,
    )?;
    module.const_set(
        "PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_pwhash::passphrase_file::SEAL_STREAM_PREFIX_BYTES,
    )?;
    module.const_set(
        "SECRETBOX_KEY_BYTES",
        dstu_core::crypto_secretbox::KEY_BYTES,
    )?;
    module.const_set("SECRETBOX_OVERHEAD", dstu_core::crypto_secretbox::OVERHEAD)?;
    module.const_set(
        "SECRETSTREAM_KEY_BYTES",
        dstu_core::crypto_secretstream::KEY_BYTES,
    )?;
    module.const_set(
        "SECRETSTREAM_HEADER_BYTES",
        dstu_core::crypto_secretstream::HEADER_BYTES,
    )?;
    module.const_set(
        "SECRETSTREAM_TAG_BYTES",
        dstu_core::crypto_secretstream::TAG_BYTES,
    )?;
    module.const_set(
        "SECRETSTREAM_CHUNK_BYTES",
        dstu_core::crypto_secretstream::CHUNK_BYTES,
    )?;
    module.const_set(
        "SECRETSTREAM_FILE_PREFIX_BYTES",
        dstu_core::crypto_secretstream::FILE_PREFIX_BYTES,
    )?;
    module.const_set(
        "SECRETSTREAM_RECORD_OVERHEAD_BYTES",
        dstu_core::crypto_secretstream::RECORD_OVERHEAD_BYTES,
    )?;
    module.const_set(
        "SECRETSTREAM_MAX_RECORD_BYTES",
        dstu_core::crypto_secretstream::MAX_RECORD_BYTES,
    )?;
    module.const_set(
        "SIGN_PRIVATE_KEY_BYTES",
        dstu_core::crypto_sign::PRIVATE_KEY_BYTES,
    )?;
    module.const_set(
        "SIGN_PUBLIC_KEY_BYTES",
        dstu_core::crypto_sign::PUBLIC_KEY_BYTES,
    )?;
    module.const_set(
        "SIGN_SIGNATURE_BYTES",
        dstu_core::crypto_sign::SIGNATURE_BYTES,
    )?;
    module.const_set("SIGN_DIGEST_BYTES", dstu_core::crypto_sign::DIGEST_BYTES)?;
    module.const_set(
        "SIGN_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_sign::CLASSICAL_SECURITY_BITS,
    )?;
    module.const_set(
        "SIGN257_PRIVATE_KEY_BYTES",
        dstu_core::crypto_sign257::PRIVATE_KEY_BYTES,
    )?;
    module.const_set(
        "SIGN257_PUBLIC_KEY_BYTES",
        dstu_core::crypto_sign257::PUBLIC_KEY_BYTES,
    )?;
    module.const_set(
        "SIGN257_SIGNATURE_BYTES",
        dstu_core::crypto_sign257::SIGNATURE_BYTES,
    )?;
    module.const_set(
        "SIGN257_DIGEST_BYTES",
        dstu_core::crypto_sign257::DIGEST_BYTES,
    )?;
    module.const_set(
        "SIGN257_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_sign257::CLASSICAL_SECURITY_BITS,
    )?;
    module.const_set(
        "SIGN431_PRIVATE_KEY_BYTES",
        dstu_core::crypto_sign431::PRIVATE_KEY_BYTES,
    )?;
    module.const_set(
        "SIGN431_PUBLIC_KEY_BYTES",
        dstu_core::crypto_sign431::PUBLIC_KEY_BYTES,
    )?;
    module.const_set(
        "SIGN431_SIGNATURE_BYTES",
        dstu_core::crypto_sign431::SIGNATURE_BYTES,
    )?;
    module.const_set(
        "SIGN431_DIGEST_BYTES",
        dstu_core::crypto_sign431::DIGEST_BYTES,
    )?;
    module.const_set(
        "SIGN431_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_sign431::CLASSICAL_SECURITY_BITS,
    )?;
    module.const_set("STREAM_KEY_BYTES", dstu_core::crypto_stream::KEY_BYTES)?;
    module.const_set("STREAM_OVERHEAD", dstu_core::crypto_stream::OVERHEAD)?;

    Ok(())
}
