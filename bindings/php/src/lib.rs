//! PHP bindings for `dstu-core` (`docs/bindings-strategy.md` T-159, `docs/TASKS.md`'s Phase 3
//! "Language bindings" section). Provisional, not yet published to PECL/Packagist - see the root
//! project's `docs/SECURITY.md`/`docs/DECISIONS.md` for the full threat model and per-construction
//! status.
//!
//! Flat `dstu_core_*`-prefixed global function naming (`dstu_core_secretbox_seal()`, etc.), one
//! Rust module per `dstu_core::crypto_*` module plus [`self_test`] (step 1) - matches the naming
//! convention PHP's own bundled `ext-sodium` extension already uses (`sodium_crypto_secretbox()`,
//! `SodiumException`), the closest same-domain, same-runtime precedent (`docs/DECISIONS.md`
//! D-142). Keys/ciphertexts/tags cross the boundary as `Binary<u8>` (a real binary string, not
//! UTF-8-validated); failures throw `DstuCoreException` (or PHP's own built-in `\ValueError` for a
//! caller-input mistake like a wrong-length key, not a crypto failure). A more idiomatic PHP
//! `crypto_secretstream` wrapper is deferred to step 3, matching every other binding's own step
//! 2/3 split.
//!
//! Nightly required on Windows only - some PHP internal functions use the `vectorcall` calling
//! convention, a nightly-only unstable Rust feature (ext-php-rs README, "Windows Requirements").
//! Linux/macOS build on stable.
#![cfg_attr(windows, feature(abi_vectorcall))]

mod auth;
mod box384;
mod box512;
mod crypto_box;
mod error;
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

use ext_php_rs::{
    builders::ModuleBuilder, constant::IntoConst, exception::PhpException,
    flags::GlobalConstantFlags, php_const, php_function, prelude::*,
};

/// Re-runs `dstu_core`'s official-vector self-check against this exact compiled build.
///
/// Throws `DstuCoreException` naming which primitive(s) failed, if any - see
/// `dstu_core::selftest` on the Rust side for what this does and does not cover.
#[php_function]
pub fn dstu_core_self_test() -> Result<(), PhpException> {
    dstu_core::selftest::run()
        .map_err(|report| PhpException::from_class::<error::DstuCoreException>(report.to_string()))
}

// `i32`, not `u8` - `IntoConst` is only implemented for signed integer/float types (PHP has no
// unsigned integer type at all; its own `int` is a 64-bit signed type), confirmed by a real build
// error rather than assumed.
#[php_const]
pub const DSTU_CORE_PWHASH_INTERACTIVE: i32 = 0;
#[php_const]
pub const DSTU_CORE_PWHASH_MODERATE: i32 = 1;
#[php_const]
pub const DSTU_CORE_PWHASH_SENSITIVE: i32 = 2;

// T-335/D-276: every size constant of the shared API spec, from the core's own value (registered
// by name, so ext-php-rs's digit-splitting default rename never touches them).
const SPEC_CONSTANTS: &[(&str, i64)] = &[
    (
        "DSTU_CORE_AUTH_KEY_BYTES",
        dstu_core::crypto_auth::KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_AUTH_TAG_BYTES",
        dstu_core::crypto_auth::TAG_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX_SECRET_KEY_BYTES",
        dstu_core::crypto_box::SECRET_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX_PUBLIC_KEY_BYTES",
        dstu_core::crypto_box::PUBLIC_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_box::CLASSICAL_SECURITY_BITS as i64,
    ),
    (
        "DSTU_CORE_BOX_OPEN_MIN_OVERHEAD",
        dstu_core::crypto_box::OPEN_MIN_OVERHEAD as i64,
    ),
    (
        "DSTU_CORE_BOX_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box::SEAL_STREAM_PREFIX_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX_OPEN_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box::OPEN_STREAM_PREFIX_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX384_SECRET_KEY_BYTES",
        dstu_core::crypto_box384::SECRET_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX384_PUBLIC_KEY_BYTES",
        dstu_core::crypto_box384::PUBLIC_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX384_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_box384::CLASSICAL_SECURITY_BITS as i64,
    ),
    (
        "DSTU_CORE_BOX384_OPEN_MIN_OVERHEAD",
        dstu_core::crypto_box384::OPEN_MIN_OVERHEAD as i64,
    ),
    (
        "DSTU_CORE_BOX384_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box384::SEAL_STREAM_PREFIX_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX384_OPEN_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box384::OPEN_STREAM_PREFIX_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX512_SECRET_KEY_BYTES",
        dstu_core::crypto_box512::SECRET_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX512_PUBLIC_KEY_BYTES",
        dstu_core::crypto_box512::PUBLIC_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX512_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_box512::CLASSICAL_SECURITY_BITS as i64,
    ),
    (
        "DSTU_CORE_BOX512_OPEN_MIN_OVERHEAD",
        dstu_core::crypto_box512::OPEN_MIN_OVERHEAD as i64,
    ),
    (
        "DSTU_CORE_BOX512_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box512::SEAL_STREAM_PREFIX_BYTES as i64,
    ),
    (
        "DSTU_CORE_BOX512_OPEN_STREAM_PREFIX_BYTES",
        dstu_core::crypto_box512::OPEN_STREAM_PREFIX_BYTES as i64,
    ),
    (
        "DSTU_CORE_GENERICHASH256_BYTES",
        dstu_core::crypto_generichash::HASH256_BYTES as i64,
    ),
    (
        "DSTU_CORE_GENERICHASH512_BYTES",
        dstu_core::crypto_generichash::HASH512_BYTES as i64,
    ),
    (
        "DSTU_CORE_KDF_KEY_BYTES",
        dstu_core::crypto_kdf::KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_KDF_CONTEXT_BYTES",
        dstu_core::crypto_kdf::CONTEXT_BYTES as i64,
    ),
    (
        "DSTU_CORE_KDF_SUBKEY_BYTES",
        dstu_core::crypto_kdf::SUBKEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_PWHASH_SALT_BYTES",
        dstu_core::crypto_pwhash::SALT_BYTES as i64,
    ),
    (
        "DSTU_CORE_PWHASH_KEY_BYTES",
        dstu_core::crypto_pwhash::KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_PWHASH_STR_BYTES",
        dstu_core::crypto_pwhash::STR_BYTES as i64,
    ),
    (
        "DSTU_CORE_PASSPHRASE_FILE_HEADER_BYTES",
        dstu_core::crypto_pwhash::passphrase_file::HEADER_BYTES as i64,
    ),
    (
        "DSTU_CORE_PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES",
        dstu_core::crypto_pwhash::passphrase_file::SEAL_STREAM_PREFIX_BYTES as i64,
    ),
    (
        "DSTU_CORE_SECRETBOX_KEY_BYTES",
        dstu_core::crypto_secretbox::KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_SECRETBOX_OVERHEAD",
        dstu_core::crypto_secretbox::OVERHEAD as i64,
    ),
    (
        "DSTU_CORE_SECRETSTREAM_KEY_BYTES",
        dstu_core::crypto_secretstream::KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_SECRETSTREAM_HEADER_BYTES",
        dstu_core::crypto_secretstream::HEADER_BYTES as i64,
    ),
    (
        "DSTU_CORE_SECRETSTREAM_TAG_BYTES",
        dstu_core::crypto_secretstream::TAG_BYTES as i64,
    ),
    (
        "DSTU_CORE_SECRETSTREAM_CHUNK_BYTES",
        dstu_core::crypto_secretstream::CHUNK_BYTES as i64,
    ),
    (
        "DSTU_CORE_SECRETSTREAM_FILE_PREFIX_BYTES",
        dstu_core::crypto_secretstream::FILE_PREFIX_BYTES as i64,
    ),
    (
        "DSTU_CORE_SECRETSTREAM_RECORD_OVERHEAD_BYTES",
        dstu_core::crypto_secretstream::RECORD_OVERHEAD_BYTES as i64,
    ),
    (
        "DSTU_CORE_SECRETSTREAM_MAX_RECORD_BYTES",
        dstu_core::crypto_secretstream::MAX_RECORD_BYTES as i64,
    ),
    (
        "DSTU_CORE_SIGN_PRIVATE_KEY_BYTES",
        dstu_core::crypto_sign::PRIVATE_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_SIGN_PUBLIC_KEY_BYTES",
        dstu_core::crypto_sign::PUBLIC_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_SIGN_SIGNATURE_BYTES",
        dstu_core::crypto_sign::SIGNATURE_BYTES as i64,
    ),
    (
        "DSTU_CORE_SIGN_DIGEST_BYTES",
        dstu_core::crypto_sign::DIGEST_BYTES as i64,
    ),
    (
        "DSTU_CORE_SIGN_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_sign::CLASSICAL_SECURITY_BITS as i64,
    ),
    (
        "DSTU_CORE_SIGN257_PRIVATE_KEY_BYTES",
        dstu_core::crypto_sign257::PRIVATE_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_SIGN257_PUBLIC_KEY_BYTES",
        dstu_core::crypto_sign257::PUBLIC_KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_SIGN257_SIGNATURE_BYTES",
        dstu_core::crypto_sign257::SIGNATURE_BYTES as i64,
    ),
    (
        "DSTU_CORE_SIGN257_DIGEST_BYTES",
        dstu_core::crypto_sign257::DIGEST_BYTES as i64,
    ),
    (
        "DSTU_CORE_SIGN257_CLASSICAL_SECURITY_BITS",
        dstu_core::crypto_sign257::CLASSICAL_SECURITY_BITS as i64,
    ),
    (
        "DSTU_CORE_STREAM_KEY_BYTES",
        dstu_core::crypto_stream::KEY_BYTES as i64,
    ),
    (
        "DSTU_CORE_STREAM_OVERHEAD",
        dstu_core::crypto_stream::OVERHEAD as i64,
    ),
];

/// Registers the constants the shared API spec renamed (T-335/D-276) with PHP's own deprecated
/// flag, so each use raises `E_DEPRECATED`; kept for one release.
///
/// # Safety
///
/// Called by PHP in MINIT, the only place a module constant may be registered.
unsafe extern "C" fn register_renamed_constants(_ty: i32, module_number: i32) -> i32 {
    let flags = GlobalConstantFlags::Persistent | GlobalConstantFlags::Deprecated;
    match (dstu_core::crypto_pwhash::SALT_BYTES as i64).register_constant_flags(
        "DSTU_CORE_PWHASH_SALTBYTES",
        module_number,
        flags,
    ) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

#[php_const]
pub const DSTU_CORE_SECRETSTREAM_TAG_MESSAGE: i32 = 0x00;
#[php_const]
pub const DSTU_CORE_SECRETSTREAM_TAG_PUSH: i32 = 0x01;
#[php_const]
pub const DSTU_CORE_SECRETSTREAM_TAG_REKEY: i32 = 0x02;
#[php_const]
pub const DSTU_CORE_SECRETSTREAM_TAG_FINAL: i32 = 0x03;

#[php_module]
pub fn module(module: ModuleBuilder) -> ModuleBuilder {
    let module = module
        .function(wrap_function!(dstu_core_self_test))
        .constant(wrap_constant!(DSTU_CORE_PWHASH_INTERACTIVE))
        .constant(wrap_constant!(DSTU_CORE_PWHASH_MODERATE))
        .constant(wrap_constant!(DSTU_CORE_PWHASH_SENSITIVE))
        .constant(wrap_constant!(DSTU_CORE_SECRETSTREAM_TAG_MESSAGE))
        .constant(wrap_constant!(DSTU_CORE_SECRETSTREAM_TAG_PUSH))
        .constant(wrap_constant!(DSTU_CORE_SECRETSTREAM_TAG_REKEY))
        .constant(wrap_constant!(DSTU_CORE_SECRETSTREAM_TAG_FINAL))
        .class::<error::DstuCoreException>()
        .startup_function(register_renamed_constants);
    let module = SPEC_CONSTANTS
        .iter()
        .fold(module, |module, &(name, value)| {
            module.constant((name, value, &[]))
        });

    let module = error::register(module);
    let module = crypto_box::register(module);
    let module = box384::register(module);
    let module = box512::register(module);
    let module = secretbox::register(module);
    let module = sign::register(module);
    let module = sign257::register(module);
    let module = auth::register(module);
    let module = kdf::register(module);
    let module = generichash::register(module);
    let module = stream::register(module);
    let module = pwhash::register(module);
    let module = randombytes::register(module);
    secretstream::register(module)
}
