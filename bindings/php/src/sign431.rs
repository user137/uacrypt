//! `crypto_sign431` wrapper - see [`dstu_core::crypto_sign431`] (DSTU 4145 `m=431`, T-338),
//! the `m=431` sibling of [`crate::sign257`]. Keys are the module's own fixed-length byte encodings: a
//! 54-byte signing key, a 108-byte uncompressed verifying key (`x || y`), a 108-byte signature
//! (`s || r`). No curve-tag byte here - distinct function names (`dstu_core_sign431_*`) are the
//! whole dispatch mechanism, matching every other binding's own D-118-driven "no tag sniffing" rule.

use ext_php_rs::{
    binary::Binary, builders::ModuleBuilder, exception::PhpException, php_function, wrap_function,
};

use crate::{
    error::IntoDstuException,
    util::{to_array, to_secret_array},
};
use dstu_core::crypto_sign431::{Signature, SigningKey, VerifyingKey};

fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey, PhpException> {
    let d = to_secret_array::<54>(bytes, "signing_key")?;
    SigningKey::from_bytes(&d).ok_or_else(|| {
        PhpException::new(
            "invalid signing key: must be nonzero and less than the curve order".to_string(),
            0,
            crate::error::value_error(),
        )
    })
}

/// Generates a fresh 54-byte signing key from the OS CSPRNG, uniform over the valid key range via
/// rejection sampling.
///
/// `#[php(name = ...)]` overrides ext-php-rs's default `RenameRule::Snake` conversion, which
/// otherwise splits a letter/digit boundary (`sign431` -> `sign_431`) - same fix as
/// `box512::dstu_core_box512_keygen`'s own doc comment explains, confirmed by a real
/// `function_exists()` check.
#[php_function]
#[php(name = "dstu_core_sign431_keygen")]
pub fn dstu_core_sign431_keygen() -> Result<Binary<u8>, PhpException> {
    let key = SigningKey::generate().dstu()?;
    Ok(Binary::from(key.to_bytes().to_vec()))
}

/// Derives the 108-byte public verifying key for `signing_key` - safe to share/publish.
#[php_function]
#[php(name = "dstu_core_sign431_verifying_key")]
pub fn dstu_core_sign431_verifying_key(
    signing_key: Binary<u8>,
) -> Result<Binary<u8>, PhpException> {
    let key = signing_key_from_bytes(&signing_key)?;
    Ok(Binary::from(
        key.verifying_key().to_uncompressed_bytes().to_vec(),
    ))
}

/// Signs `message` under `signing_key`, hashing it with Kupyna-384 and deriving the ephemeral
/// nonce deterministically. Returns a 108-byte signature.
/// An empty message is refused with an argument error.
#[php_function]
#[php(name = "dstu_core_sign431_message")]
pub fn dstu_core_sign431_message(
    signing_key: Binary<u8>,
    message: Binary<u8>,
) -> Result<Binary<u8>, PhpException> {
    let key = signing_key_from_bytes(&signing_key)?;
    Ok(Binary::from(
        key.sign(&message)
            .map_err(|e| PhpException::new(e.to_string(), 0, crate::error::value_error()))?
            .to_bytes()
            .to_vec(),
    ))
}

/// Verifies `signature` against `message` under the 108-byte `verifying_key`. Returns `true`/
/// `false` rather than throwing - matches the wrapped `dstu_core::crypto_sign431` API.
/// An empty message never verifies.
#[php_function]
#[php(name = "dstu_core_sign431_verify")]
pub fn dstu_core_sign431_verify(
    verifying_key: Binary<u8>,
    message: Binary<u8>,
    signature: Binary<u8>,
) -> Result<bool, PhpException> {
    let verifying_key_bytes = to_array::<108>(&verifying_key, "verifying_key")?;
    let key = VerifyingKey::from_uncompressed_bytes(&verifying_key_bytes);
    let sig_bytes = to_array::<108>(&signature, "signature")?;
    Ok(key.verify(&message, &Signature::from_bytes(&sig_bytes)))
}

/// Signs a precomputed 48-byte Kupyna-384 `digest` instead of a message - for a caller that
/// hashed the data itself (a large file, streamed). Returns a 108-byte signature.
/// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
/// does not show it (D-287).
#[php_function]
#[php(name = "dstu_core_sign431_digest")]
pub fn dstu_core_sign431_digest(
    signing_key: Binary<u8>,
    digest: Binary<u8>,
) -> Result<Binary<u8>, PhpException> {
    let key = signing_key_from_bytes(&signing_key)?;
    let digest = to_array::<48>(&digest, "digest")?;
    Ok(Binary::from(key.sign_digest(&digest).to_bytes().to_vec()))
}

/// Verifies `signature` over a precomputed 48-byte `digest`. Returns `true`/`false`, as
/// `dstu_core_sign431_verify` does.
/// A digest does not show that the message was empty, which DSTU 4145 excludes: check
/// that first (D-287).
#[php_function]
#[php(name = "dstu_core_sign431_verify_digest")]
pub fn dstu_core_sign431_verify_digest(
    verifying_key: Binary<u8>,
    digest: Binary<u8>,
    signature: Binary<u8>,
) -> Result<bool, PhpException> {
    let key =
        VerifyingKey::from_uncompressed_bytes(&to_array::<108>(&verifying_key, "verifying_key")?);
    let digest = to_array::<48>(&digest, "digest")?;
    let signature = Signature::from_bytes(&to_array::<108>(&signature, "signature")?);
    Ok(key.verify_digest(&digest, &signature))
}

/// Registers this module's functions - see `secretbox::register`'s doc comment for why each
/// module registers its own.
pub fn register(module: ModuleBuilder) -> ModuleBuilder {
    module
        .function(wrap_function!(dstu_core_sign431_keygen))
        .function(wrap_function!(dstu_core_sign431_verifying_key))
        .function(wrap_function!(dstu_core_sign431_message))
        .function(wrap_function!(dstu_core_sign431_verify))
        .function(wrap_function!(dstu_core_sign431_digest))
        .function(wrap_function!(dstu_core_sign431_verify_digest))
}
