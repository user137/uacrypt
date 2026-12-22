//! `crypto_sign431` wrapper - see [`dstu_core::crypto_sign431`] (DSTU 4145 `m=431`, T-338),
//! the `m=431` sibling of [`crate::sign257`]. Keys are the module's own fixed-length byte encodings: a
//! 54-byte signing key, a 108-byte uncompressed verifying key (`x || y`), a 108-byte signature
//! (`s || r`). No curve-tag byte here - distinct method names (`sign431_*`) are the whole dispatch
//! mechanism, matching every other binding's own D-118-driven "no tag sniffing" rule.

use crate::util::{to_array, to_secret_array, IntoDstuError};
use dstu_core::crypto_sign431::{Signature, SigningKey, VerifyingKey};
use magnus::{Error, RString, Ruby};

fn signing_key_from_bytes(ruby: &Ruby, bytes: &[u8]) -> Result<SigningKey, Error> {
    let d = to_secret_array::<54>(ruby, bytes, "signing_key")?;
    SigningKey::from_bytes(&d).ok_or_else(|| {
        Error::new(
            ruby.exception_arg_error(),
            "invalid signing key: must be nonzero and less than the curve order",
        )
    })
}

/// Generates a fresh 54-byte signing key from the OS CSPRNG, uniform over the valid key range via
/// rejection sampling.
pub fn sign431_keygen(ruby: &Ruby) -> Result<RString, Error> {
    let key = SigningKey::generate().dstu(ruby)?;
    Ok(ruby.str_from_slice(&key.to_bytes()[..]))
}

/// Derives the 108-byte public verifying key for `signing_key` - safe to share/publish.
pub fn sign431_verifying_key(ruby: &Ruby, signing_key: RString) -> Result<RString, Error> {
    let key = signing_key_from_bytes(ruby, &signing_key.to_bytes())?;
    Ok(ruby.str_from_slice(&key.verifying_key().to_uncompressed_bytes()))
}

/// Signs `message` under `signing_key`, hashing it with Kupyna-384 and deriving the ephemeral
/// nonce deterministically. Returns a 108-byte signature.
/// An empty message is refused with an argument error.
pub fn sign431_message(
    ruby: &Ruby,
    signing_key: RString,
    message: RString,
) -> Result<RString, Error> {
    let key = signing_key_from_bytes(ruby, &signing_key.to_bytes())?;
    Ok(ruby.str_from_slice(
        &key.sign(&message.to_bytes())
            .map_err(|e| Error::new(ruby.exception_arg_error(), e.to_string()))?
            .to_bytes(),
    ))
}

/// Verifies `signature` against `message` under the 108-byte `verifying_key`. Returns `true`/
/// `false` rather than raising - matches the wrapped `dstu_core::crypto_sign431` API.
/// An empty message never verifies.
pub fn sign431_verify(
    ruby: &Ruby,
    verifying_key: RString,
    message: RString,
    signature: RString,
) -> Result<bool, Error> {
    let verifying_key_bytes = to_array::<108>(ruby, &verifying_key.to_bytes(), "verifying_key")?;
    let key = VerifyingKey::from_uncompressed_bytes(&verifying_key_bytes);
    let sig_bytes = to_array::<108>(ruby, &signature.to_bytes(), "signature")?;
    Ok(key.verify(&message.to_bytes(), &Signature::from_bytes(&sig_bytes)))
}

/// Signs a precomputed 48-byte Kupyna-384 `digest` instead of a message - for a caller that
/// hashed the data itself (a large file, streamed). Returns a 108-byte signature.
/// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
/// does not show it (D-287).
pub fn sign431_digest(
    ruby: &Ruby,
    signing_key: RString,
    digest: RString,
) -> Result<RString, Error> {
    let key = signing_key_from_bytes(ruby, &signing_key.to_bytes())?;
    let digest = to_array::<48>(ruby, &digest.to_bytes(), "digest")?;
    Ok(ruby.str_from_slice(&key.sign_digest(&digest).to_bytes()))
}

/// Verifies `signature` over a precomputed 48-byte `digest`. Returns `true`/`false`, as
/// `sign431_verify` does.
/// A digest does not show that the message was empty, which DSTU 4145 excludes: check
/// that first (D-287).
pub fn sign431_verify_digest(
    ruby: &Ruby,
    verifying_key: RString,
    digest: RString,
    signature: RString,
) -> Result<bool, Error> {
    let key = VerifyingKey::from_uncompressed_bytes(&to_array::<108>(
        ruby,
        &verifying_key.to_bytes(),
        "verifying_key",
    )?);
    let digest = to_array::<48>(ruby, &digest.to_bytes(), "digest")?;
    let sig = Signature::from_bytes(&to_array::<108>(ruby, &signature.to_bytes(), "signature")?);
    Ok(key.verify_digest(&digest, &sig))
}
