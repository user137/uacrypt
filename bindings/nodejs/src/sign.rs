//! `crypto_sign` wrapper - see `dstu_core::crypto_sign` (DSTU 4145, deterministic nonce, no RNG
//! dependency for signing itself - only [`sign_keygen`] touches the OS CSPRNG). Keys are the
//! module's own fixed-length byte encodings: a 21-byte signing key, a 42-byte uncompressed
//! verifying key (`x || y`, not the DSTU standard's own compressed point encoding - see
//! `dstu_core::crypto_sign`'s module doc), a 42-byte signature (`s || r`).

// Wraps the deprecated m=163 types on purpose; JS callers see `@deprecated` in the typings instead.
#![allow(deprecated)]

use crate::util::Result;
use crate::util::{to_array, to_secret_array, IntoDstuError};
use dstu_core::crypto_sign::{Signature, SigningKey, VerifyingKey};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey> {
    let d = to_secret_array::<21>(bytes, "signing_key")?;
    SigningKey::from_bytes(&d).ok_or_else(|| {
        crate::util::argument("invalid signing key: must be nonzero and less than the curve order")
    })
}

/// Generates a fresh 21-byte signing key from the OS CSPRNG, uniform over the valid key range via
/// rejection sampling.
///
/// @deprecated DSTU 4145 m=163 gives about 80-bit security; use the `sign257*` functions.
#[napi(js_name = "signKeygen")]
pub fn sign_keygen() -> Result<Buffer> {
    SigningKey::generate()
        .dstu()
        .map(|key| Buffer::from(key.to_bytes().to_vec()))
}

/// Derives the 42-byte public verifying key for `signing_key` - safe to share/publish.
///
/// @deprecated DSTU 4145 m=163 gives about 80-bit security; use the `sign257*` functions.
#[napi(js_name = "signVerifyingKey")]
pub fn sign_verifying_key(signing_key: Buffer) -> Result<Buffer> {
    let key = signing_key_from_bytes(&signing_key)?;
    Ok(Buffer::from(
        key.verifying_key().to_uncompressed_bytes().to_vec(),
    ))
}

/// Signs `message` under `signing_key`, hashing it with Kupyna-256 and deriving the ephemeral
/// nonce deterministically. Returns a 42-byte signature.
///
/// @deprecated DSTU 4145 m=163 gives about 80-bit security; use the `sign257*` functions.
/// An empty message is refused with an argument error.
#[napi(js_name = "signMessage")]
pub fn sign_message(signing_key: Buffer, message: Buffer) -> Result<Buffer> {
    let key = signing_key_from_bytes(&signing_key)?;
    Ok(Buffer::from(
        key.sign(&message)
            .map_err(|e| crate::util::argument(e.to_string()))?
            .to_bytes()
            .to_vec(),
    ))
}

/// Verifies `signature` against `message` under the 42-byte `verifying_key`. Returns `true`/
/// `false` rather than throwing - matches the wrapped `dstu_core::crypto_sign` API.
///
/// @deprecated DSTU 4145 m=163 gives about 80-bit security; use the `sign257*` functions.
/// An empty message never verifies.
#[napi(js_name = "signVerify")]
pub fn sign_verify(verifying_key: Buffer, message: Buffer, signature: Buffer) -> Result<bool> {
    let verifying_key_bytes = to_array::<42>(&verifying_key, "verifying_key")?;
    let key = VerifyingKey::from_uncompressed_bytes(&verifying_key_bytes);
    let sig_bytes = to_array::<42>(&signature, "signature")?;
    Ok(key.verify(&message, &Signature::from_bytes(&sig_bytes)))
}

/// Signs a precomputed 32-byte Kupyna-256 `digest` instead of a message - for a caller that
/// hashed the data itself (a large file, streamed). Returns a 42-byte signature.
///
/// @deprecated DSTU 4145 m=163 gives about 80-bit security; use `sign257Digest`/`sign257VerifyDigest` for new keys.
/// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
/// does not show it (D-287).
#[napi]
pub fn sign_digest(signing_key: Buffer, digest: Buffer) -> Result<Buffer> {
    let key = signing_key_from_bytes(&signing_key)?;
    let digest = to_array::<32>(&digest, "digest")?;
    Ok(key.sign_digest(&digest).to_bytes().to_vec().into())
}

/// Verifies `signature` over a precomputed 32-byte `digest`. Returns `true`/`false`, as
/// `signVerify` does.
///
/// @deprecated DSTU 4145 m=163 gives about 80-bit security; use `sign257Digest`/`sign257VerifyDigest` for new keys.
/// A digest does not show that the message was empty, which DSTU 4145 excludes: check
/// that first (D-287).
#[napi]
pub fn sign_verify_digest(
    verifying_key: Buffer,
    digest: Buffer,
    signature: Buffer,
) -> Result<bool> {
    let key =
        VerifyingKey::from_uncompressed_bytes(&to_array::<42>(&verifying_key, "verifying_key")?);
    let digest = to_array::<32>(&digest, "digest")?;
    let sig = Signature::from_bytes(&to_array::<42>(&signature, "signature")?);
    Ok(key.verify_digest(&digest, &sig))
}
