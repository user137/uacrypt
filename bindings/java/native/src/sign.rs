//! `crypto_sign` wrapper - see [`dstu_core::crypto_sign`] (DSTU 4145, deterministic nonce, no RNG
//! dependency for signing itself - only `keygen` touches the OS CSPRNG). Keys are the module's
//! own fixed-length byte encodings: a 21-byte signing key, a 42-byte uncompressed verifying key
//! (`x || y`), a 42-byte signature (`s || r`) - matches `bindings/python/src/sign.rs` exactly.

// Wraps the deprecated m=163 types on purpose; Java callers see @Deprecated on Sign instead.
#![allow(deprecated)]

use crate::util::{guard, to_array, to_secret_array, Failure, IntoCrypto};
use dstu_core::crypto_sign::{Signature, SigningKey, VerifyingKey};
use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jbyteArray, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::ptr;

fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey, Failure> {
    let d = to_secret_array::<21>(bytes, "signingKey")?;
    SigningKey::from_bytes(&d).ok_or_else(|| {
        Failure::Misuse(
            "invalid signing key: must be nonzero and less than the curve order".to_string(),
        )
    })
}

/// Generates a fresh 21-byte signing key from the OS CSPRNG, uniform over the valid key range via
/// rejection sampling.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign_keygen<'local>(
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

/// Derives the 42-byte public verifying key for `signingKey` - safe to share/publish.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign_verifyingKey<'local>(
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

/// Signs `message` under `signingKey`, hashing it with Kupyna-256 and deriving the ephemeral
/// nonce deterministically. Returns a 42-byte signature.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign_sign<'local>(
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

/// Verifies `signature` against `message` under the 42-byte `verifyingKey`. Returns `true`/
/// `false` rather than throwing - matches the wrapped `dstu_core::crypto_sign` API.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign_verify<'local>(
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
        let verifying_key_bytes = to_array::<42>(&verifying_key_bytes, "verifyingKey")?;
        let key = VerifyingKey::from_uncompressed_bytes(&verifying_key_bytes);
        let signature_bytes = to_array::<42>(&signature_bytes, "signature")?;
        let signature = Signature::from_bytes(&signature_bytes);
        Ok(if key.verify(&message_bytes, &signature) {
            JNI_TRUE
        } else {
            JNI_FALSE
        })
    })
}

/// Signs a precomputed 32-byte Kupyna-256 `digest` instead of a message - for a caller that hashed
/// the data itself (a large file, streamed). Returns a 42-byte signature.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign_signDigest<'local>(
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
        let digest = to_array::<32>(&digest_bytes, "digest")?;
        Ok(env
            .byte_array_from_slice(&key.sign_digest(&digest).to_bytes())
            .expect("byte_array_from_slice")
            .into_raw())
    })
}

/// Verifies `signature` over a precomputed 32-byte `digest`. Returns `true`/`false`, as `verify`
/// does.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_Sign_verifyDigest<'local>(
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
        let key = VerifyingKey::from_uncompressed_bytes(&to_array::<42>(
            &verifying_key_bytes,
            "verifyingKey",
        )?);
        let digest = to_array::<32>(&digest_bytes, "digest")?;
        let signature = Signature::from_bytes(&to_array::<42>(&signature_bytes, "signature")?);
        Ok(if key.verify_digest(&digest, &signature) {
            JNI_TRUE
        } else {
            JNI_FALSE
        })
    })
}
