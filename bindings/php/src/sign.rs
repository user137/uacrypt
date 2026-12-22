//! `crypto_sign` wrapper - see [`dstu_core::crypto_sign`] (DSTU 4145, deterministic nonce, no RNG
//! dependency for signing itself - only [`dstu_core_sign_keygen`] touches the OS CSPRNG). Keys are
//! the module's own fixed-length byte encodings: a 21-byte signing key, a 42-byte uncompressed
//! verifying key (`x || y`, not the DSTU standard's own compressed point encoding - see
//! `dstu_core::crypto_sign`'s module doc), a 42-byte signature (`s || r`).

// Wraps the deprecated m=163 types on purpose; PHP callers get E_DEPRECATED instead (T-334).
#![allow(deprecated)]

use ext_php_rs::{
    binary::Binary, builders::ModuleBuilder, exception::PhpException, php_function, wrap_function,
};

use crate::{
    error::IntoDstuException,
    util::{to_array, to_secret_array},
};
use dstu_core::crypto_sign::{Signature, SigningKey, VerifyingKey};

const M163_DEPRECATION: &str = "DSTU 4145 m=163 gives about 80-bit security and is deprecated; use the dstu_core_sign257_* functions for new keys";

fn deprecation_threw() -> bool {
    crate::util::deprecation_threw(M163_DEPRECATION)
}

fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey, PhpException> {
    let d = to_secret_array::<21>(bytes, "signing_key")?;
    SigningKey::from_bytes(&d).ok_or_else(|| {
        PhpException::new(
            "invalid signing key: must be nonzero and less than the curve order".to_string(),
            0,
            crate::error::value_error(),
        )
    })
}

/// Generates a fresh 21-byte signing key from the OS CSPRNG, uniform over the valid key range via
/// rejection sampling.
#[php_function]
pub fn dstu_core_sign_keygen() -> Result<Binary<u8>, PhpException> {
    if deprecation_threw() {
        return Ok(Binary::from(Vec::new()));
    }
    let key = SigningKey::generate().dstu()?;
    Ok(Binary::from(key.to_bytes().to_vec()))
}

/// Derives the 42-byte public verifying key for `signing_key` - safe to share/publish.
#[php_function]
pub fn dstu_core_sign_verifying_key(signing_key: Binary<u8>) -> Result<Binary<u8>, PhpException> {
    if deprecation_threw() {
        return Ok(Binary::from(Vec::new()));
    }
    let key = signing_key_from_bytes(&signing_key)?;
    Ok(Binary::from(
        key.verifying_key().to_uncompressed_bytes().to_vec(),
    ))
}

/// Signs `message` under `signing_key`, hashing it with Kupyna-256 and deriving the ephemeral
/// nonce deterministically. Returns a 42-byte signature.
/// An empty message is refused with an argument error.
#[php_function]
pub fn dstu_core_sign_message(
    signing_key: Binary<u8>,
    message: Binary<u8>,
) -> Result<Binary<u8>, PhpException> {
    if deprecation_threw() {
        return Ok(Binary::from(Vec::new()));
    }
    let key = signing_key_from_bytes(&signing_key)?;
    Ok(Binary::from(
        key.sign(&message)
            .map_err(|e| PhpException::new(e.to_string(), 0, crate::error::value_error()))?
            .to_bytes()
            .to_vec(),
    ))
}

/// Verifies `signature` against `message` under the 42-byte `verifying_key`. Returns `true`/
/// `false` rather than throwing - matches the wrapped `dstu_core::crypto_sign` API.
/// An empty message never verifies.
#[php_function]
pub fn dstu_core_sign_verify(
    verifying_key: Binary<u8>,
    message: Binary<u8>,
    signature: Binary<u8>,
) -> Result<bool, PhpException> {
    if deprecation_threw() {
        return Ok(false);
    }
    let verifying_key_bytes = to_array::<42>(&verifying_key, "verifying_key")?;
    let key = VerifyingKey::from_uncompressed_bytes(&verifying_key_bytes);
    let sig_bytes = to_array::<42>(&signature, "signature")?;
    Ok(key.verify(&message, &Signature::from_bytes(&sig_bytes)))
}

/// Signs a precomputed 32-byte Kupyna-256 `digest` instead of a message - for a caller that
/// hashed the data itself (a large file, streamed). Returns a 42-byte signature.
/// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
/// does not show it (D-287).
#[php_function]
#[php(name = "dstu_core_sign_digest")]
pub fn dstu_core_sign_digest(
    signing_key: Binary<u8>,
    digest: Binary<u8>,
) -> Result<Binary<u8>, PhpException> {
    if deprecation_threw() {
        return Ok(Binary::from(Vec::new()));
    }
    let key = signing_key_from_bytes(&signing_key)?;
    let digest = to_array::<32>(&digest, "digest")?;
    Ok(Binary::from(key.sign_digest(&digest).to_bytes().to_vec()))
}

/// Verifies `signature` over a precomputed 32-byte `digest`. Returns `true`/`false`, as
/// `dstu_core_sign_verify` does.
/// A digest does not show that the message was empty, which DSTU 4145 excludes: check
/// that first (D-287).
#[php_function]
#[php(name = "dstu_core_sign_verify_digest")]
pub fn dstu_core_sign_verify_digest(
    verifying_key: Binary<u8>,
    digest: Binary<u8>,
    signature: Binary<u8>,
) -> Result<bool, PhpException> {
    if deprecation_threw() {
        return Ok(false);
    }
    let key =
        VerifyingKey::from_uncompressed_bytes(&to_array::<42>(&verifying_key, "verifying_key")?);
    let digest = to_array::<32>(&digest, "digest")?;
    let signature = Signature::from_bytes(&to_array::<42>(&signature, "signature")?);
    Ok(key.verify_digest(&digest, &signature))
}

/// Registers this module's functions - see `secretbox::register`'s doc comment for why each
/// module registers its own.
pub fn register(module: ModuleBuilder) -> ModuleBuilder {
    module
        .function(wrap_function!(dstu_core_sign_keygen))
        .function(wrap_function!(dstu_core_sign_verifying_key))
        .function(wrap_function!(dstu_core_sign_message))
        .function(wrap_function!(dstu_core_sign_verify))
        .function(wrap_function!(dstu_core_sign_digest))
        .function(wrap_function!(dstu_core_sign_verify_digest))
}
