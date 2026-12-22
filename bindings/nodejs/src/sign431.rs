//! `crypto_sign431` wrapper - see `dstu_core::crypto_sign431` (DSTU 4145 `m=431`, T-338),
//! the `m=431` sibling of [`crate::sign257`]. Keys are the module's own fixed-length byte encodings: a
//! 54-byte signing key, a 108-byte uncompressed verifying key (`x || y`), a 108-byte signature
//! (`s || r`). No curve-tag byte here - distinct function names (`sign431*`) are the whole
//! dispatch mechanism, matching every other binding's own D-118-driven "no tag sniffing" rule.

use crate::util::Result;
use crate::util::{to_array, to_secret_array, IntoDstuError};
use dstu_core::crypto_sign431::{Signature, SigningKey, VerifyingKey};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey> {
    let d = to_secret_array::<54>(bytes, "signingKey")?;
    SigningKey::from_bytes(&d).ok_or_else(|| {
        crate::util::argument("invalid signing key: must be nonzero and less than the curve order")
    })
}

/// Generates a fresh 54-byte signing key from the OS CSPRNG, uniform over the valid key range via
/// rejection sampling.
#[napi(js_name = "sign431Keygen")]
pub fn sign431_keygen() -> Result<Buffer> {
    SigningKey::generate()
        .dstu()
        .map(|key| Buffer::from(key.to_bytes().to_vec()))
}

/// Derives the 108-byte public verifying key for `signingKey` - safe to share/publish.
#[napi(js_name = "sign431VerifyingKey")]
pub fn sign431_verifying_key(signing_key: Buffer) -> Result<Buffer> {
    let key = signing_key_from_bytes(&signing_key)?;
    Ok(Buffer::from(
        key.verifying_key().to_uncompressed_bytes().to_vec(),
    ))
}

/// Signs `message` under `signingKey`, hashing it with Kupyna-384 and deriving the ephemeral
/// nonce deterministically. Returns a 108-byte signature.
/// An empty message is refused with an argument error.
#[napi(js_name = "sign431Message")]
pub fn sign431_message(signing_key: Buffer, message: Buffer) -> Result<Buffer> {
    let key = signing_key_from_bytes(&signing_key)?;
    Ok(Buffer::from(
        key.sign(&message)
            .map_err(|e| crate::util::argument(e.to_string()))?
            .to_bytes()
            .to_vec(),
    ))
}

/// Verifies `signature` against `message` under the 108-byte `verifyingKey`. Returns `true`/
/// `false` rather than throwing - matches the wrapped `dstu_core::crypto_sign431` API.
/// An empty message never verifies.
#[napi(js_name = "sign431Verify")]
pub fn sign431_verify(verifying_key: Buffer, message: Buffer, signature: Buffer) -> Result<bool> {
    let verifying_key_bytes = to_array::<108>(&verifying_key, "verifyingKey")?;
    let key = VerifyingKey::from_uncompressed_bytes(&verifying_key_bytes);
    let sig_bytes = to_array::<108>(&signature, "signature")?;
    Ok(key.verify(&message, &Signature::from_bytes(&sig_bytes)))
}

/// Signs a precomputed 48-byte Kupyna-384 `digest` instead of a message - for a caller that
/// hashed the data itself (a large file, streamed). Returns a 108-byte signature.
/// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
/// does not show it (D-287).
#[napi]
pub fn sign431_digest(signing_key: Buffer, digest: Buffer) -> Result<Buffer> {
    let key = signing_key_from_bytes(&signing_key)?;
    let digest = to_array::<48>(&digest, "digest")?;
    Ok(key.sign_digest(&digest).to_bytes().to_vec().into())
}

/// Verifies `signature` over a precomputed 48-byte `digest`. Returns `true`/`false`, as
/// `sign431Verify` does.
/// A digest does not show that the message was empty, which DSTU 4145 excludes: check
/// that first (D-287).
#[napi]
pub fn sign431_verify_digest(
    verifying_key: Buffer,
    digest: Buffer,
    signature: Buffer,
) -> Result<bool> {
    let key =
        VerifyingKey::from_uncompressed_bytes(&to_array::<108>(&verifying_key, "verifying_key")?);
    let digest = to_array::<48>(&digest, "digest")?;
    let sig = Signature::from_bytes(&to_array::<108>(&signature, "signature")?);
    Ok(key.verify_digest(&digest, &sig))
}
