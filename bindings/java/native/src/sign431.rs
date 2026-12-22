//! `crypto_sign431` wrapper - see [`dstu_core::crypto_sign431`] (DSTU 4145 `m=431`, T-338),
//! the `m=431` sibling of [`crate::sign257`]. Keys are the module's own fixed-length byte encodings: a
//! 54-byte signing key, a 108-byte uncompressed verifying key (`x || y`), a 108-byte signature
//! (`s || r`). No curve-tag byte here - the distinct `Sign431` Java class is the whole dispatch
//! mechanism, matching every other binding's own D-118-driven "no tag sniffing" rule.

use crate::util::{guard, to_array, to_secret_array, Failure, IntoCrypto};
use dstu_core::crypto_sign431::{Signature, SigningKey, VerifyingKey};
use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jbyteArray, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::ptr;

fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey, Failure> {
    let d = to_secret_array::<54>(bytes, "signingKey")?;
    SigningKey::from_bytes(&d).ok_or_else(|| {
        Failure::Misuse(
            "invalid signing key: must be nonzero and less than the curve order".to_string(),
        )
    })
}

/// Generates a fresh 54-byte signing key from the OS CSPRNG, uniform over the valid key range via
/// rejection sampling.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign431_keygen<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    guard(&mut env, ptr::null_mut(), |env| {
        let key = SigningKey::generate().crypto()?;
        Ok(env
            .byte_array_from_slice(&key.to_bytes()[..])
            .expect("byte_array_from_slice")
            .into_raw())
    })
}

/// Derives the 108-byte public verifying key for `signingKey` - safe to share/publish.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign431_verifyingKey<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    signing_key: JByteArray<'local>,
) -> jbyteArray {
    guard(&mut env, ptr::null_mut(), |env| {
        let signing_key_bytes = env
            .convert_byte_array(&signing_key)
            .expect("convert signingKey");
        let key = signing_key_from_bytes(&signing_key_bytes)?;
        Ok(env
            .byte_array_from_slice(&key.verifying_key().to_uncompressed_bytes())
            .expect("byte_array_from_slice")
            .into_raw())
    })
}

/// Signs `message` under `signingKey`, hashing it with Kupyna-384 and deriving the ephemeral
/// nonce deterministically. Returns a 108-byte signature.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign431_sign<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    signing_key: JByteArray<'local>,
    message: JByteArray<'local>,
) -> jbyteArray {
    guard(&mut env, ptr::null_mut(), |env| {
        let signing_key_bytes = env
            .convert_byte_array(&signing_key)
            .expect("convert signingKey");
        let message_bytes = env.convert_byte_array(&message).expect("convert message");
        let key = signing_key_from_bytes(&signing_key_bytes)?;
        Ok(env
            .byte_array_from_slice(
                &key.sign(&message_bytes)
                    .map_err(|e| Failure::Misuse(e.to_string()))?
                    .to_bytes(),
            )
            .expect("byte_array_from_slice")
            .into_raw())
    })
}

/// Verifies `signature` against `message` under the 108-byte `verifyingKey`. Returns `true`/
/// `false` rather than throwing - matches the wrapped `dstu_core::crypto_sign431` API.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign431_verify<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    verifying_key: JByteArray<'local>,
    message: JByteArray<'local>,
    signature: JByteArray<'local>,
) -> jboolean {
    guard(&mut env, JNI_FALSE, |env| {
        let verifying_key_bytes = env
            .convert_byte_array(&verifying_key)
            .expect("convert verifyingKey");
        let message_bytes = env.convert_byte_array(&message).expect("convert message");
        let signature_bytes = env
            .convert_byte_array(&signature)
            .expect("convert signature");
        let verifying_key_bytes = to_array::<108>(&verifying_key_bytes, "verifyingKey")?;
        let key = VerifyingKey::from_uncompressed_bytes(&verifying_key_bytes);
        let signature_bytes = to_array::<108>(&signature_bytes, "signature")?;
        let signature = Signature::from_bytes(&signature_bytes);
        Ok(if key.verify(&message_bytes, &signature) {
            JNI_TRUE
        } else {
            JNI_FALSE
        })
    })
}

/// Signs a precomputed 48-byte Kupyna-384 `digest` instead of a message - for a caller that hashed
/// the data itself (a large file, streamed). Returns a 108-byte signature.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign431_signDigest<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    signing_key: JByteArray<'local>,
    digest: JByteArray<'local>,
) -> jbyteArray {
    guard(&mut env, ptr::null_mut(), |env| {
        let signing_key_bytes = env
            .convert_byte_array(&signing_key)
            .expect("convert signingKey");
        let digest_bytes = env.convert_byte_array(&digest).expect("convert digest");
        let key = signing_key_from_bytes(&signing_key_bytes)?;
        let digest = to_array::<48>(&digest_bytes, "digest")?;
        Ok(env
            .byte_array_from_slice(&key.sign_digest(&digest).to_bytes())
            .expect("byte_array_from_slice")
            .into_raw())
    })
}

/// Verifies `signature` over a precomputed 48-byte `digest`. Returns `true`/`false`, as `verify`
/// does.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign431_verifyDigest<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    verifying_key: JByteArray<'local>,
    digest: JByteArray<'local>,
    signature: JByteArray<'local>,
) -> jboolean {
    guard(&mut env, JNI_FALSE, |env| {
        let verifying_key_bytes = env
            .convert_byte_array(&verifying_key)
            .expect("convert verifyingKey");
        let digest_bytes = env.convert_byte_array(&digest).expect("convert digest");
        let signature_bytes = env
            .convert_byte_array(&signature)
            .expect("convert signature");
        let key = VerifyingKey::from_uncompressed_bytes(&to_array::<108>(
            &verifying_key_bytes,
            "verifyingKey",
        )?);
        let digest = to_array::<48>(&digest_bytes, "digest")?;
        let signature = Signature::from_bytes(&to_array::<108>(&signature_bytes, "signature")?);
        Ok(if key.verify_digest(&digest, &signature) {
            JNI_TRUE
        } else {
            JNI_FALSE
        })
    })
}
