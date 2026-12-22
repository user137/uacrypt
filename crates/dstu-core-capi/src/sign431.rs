//! `crypto_sign431` C ABI (`dstu_core::crypto_sign431`) - DSTU 4145 `m=431` signatures, the
//! sibling of [`crate::sign257`] with the same shape (`docs/TASKS.md` T-338, `docs/DECISIONS.md`
//! D-280). `dstu_sign431`/`dstu_verify431` hash the message internally with Kupyna-384;
//! `dstu_sign431_digest`/`dstu_verify431_digest` take a 48-byte Kupyna-384 digest. Plain untagged
//! 54/108-byte encodings, as in [`crate::sign257`].
//!
//! `dstu_verifying_key431_from_bytes` is infallible, with no on-curve check, as in
//! [`crate::sign257`]: `hazmat::dstu4145::signature431::verify` rejects a point off the curve or
//! outside the prime-order subgroup before the verify equation uses it.
//!
//! About 192-bit security (bounded by the Kupyna-384 digest; the curve alone gives about 215). It
//! rests on the elliptic-curve discrete logarithm problem: see `docs/SECURITY.md` "Elliptic-curve
//! exposure". Tools built for Ukrainian qualified signatures (m=257) do not verify m=431.

use crate::error::DstuStatus;
use crate::util::{guard_bool, guard_ptr, guard_status, guard_void, overlaps, slice_from_raw};
use dstu_core::crypto_sign431::{Signature, SigningKey, VerifyingKey};

pub const DSTU_SIGN431_PRIVATE_KEY_BYTES: usize = 54;
pub const DSTU_SIGN431_PUBLIC_KEY_BYTES: usize = 108;
pub const DSTU_SIGN431_SIGNATURE_BYTES: usize = 108;
pub const DSTU_SIGN431_DIGEST_BYTES: usize = 48;
/// Classical (pre-quantum, generic-attack) security level in bits, bounded by the Kupyna-384 digest
/// (the curve alone gives about 215) - not a guarantee;
/// see `docs/SECURITY.md` "Elliptic-curve exposure" (T-334). Equals the library's
/// `crypto_sign431::CLASSICAL_SECURITY_BITS`.
pub const DSTU_SIGN431_CLASSICAL_SECURITY_BITS: u32 = 192;

/// Opaque signing-key handle. `dstu_sign431_key_free`'s `Box::from_raw` fires the wrapped
/// `SigningKey`'s own `Zeroize`-on-`Drop` impl.
pub struct DstuSigningKey431(SigningKey);

/// Generates a fresh signing key from the OS CSPRNG. Returns `DSTU_OK` (writing `*out`) or
/// `DSTU_ERR_RANDOM`/`DSTU_ERR_NULL_POINTER`.
///
/// # Safety
///
/// `out` must be a valid, non-null pointer to a `*mut DstuSigningKey431`.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_sign431_key_generate(out: *mut *mut DstuSigningKey431) -> DstuStatus {
    guard_status(|| {
        if out.is_null() {
            return DstuStatus::DSTU_ERR_NULL_POINTER;
        }
        match SigningKey::generate() {
            Ok(key) => {
                unsafe { *out = Box::into_raw(Box::new(DstuSigningKey431(key))) };
                DstuStatus::DSTU_OK
            }
            Err(_) => DstuStatus::DSTU_ERR_RANDOM,
        }
    })
}

/// Builds a signing key from a big-endian `DSTU_SIGN431_PRIVATE_KEY_BYTES`-byte scalar `d`.
/// Returns `DSTU_ERR_INVALID_KEY` if `d` is zero or >= the curve order, `DSTU_ERR_NULL_POINTER` if
/// `d`/`out` is NULL.
///
/// # Safety
///
/// `d` must be valid for reads of `DSTU_SIGN431_PRIVATE_KEY_BYTES` bytes when non-null; `out` must
/// be a valid, non-null pointer to a `*mut DstuSigningKey431`.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_sign431_key_from_bytes(
    d: *const u8,
    out: *mut *mut DstuSigningKey431,
) -> DstuStatus {
    guard_status(|| {
        if d.is_null() || out.is_null() {
            return DstuStatus::DSTU_ERR_NULL_POINTER;
        }
        // T-242: the stack copy of the key is wiped when this returns.
        let mut bytes = zeroize::Zeroizing::new([0u8; DSTU_SIGN431_PRIVATE_KEY_BYTES]);
        bytes.copy_from_slice(unsafe {
            std::slice::from_raw_parts(d, DSTU_SIGN431_PRIVATE_KEY_BYTES)
        });
        match SigningKey::from_bytes(&bytes) {
            Some(key) => {
                unsafe { *out = Box::into_raw(Box::new(DstuSigningKey431(key))) };
                DstuStatus::DSTU_OK
            }
            None => DstuStatus::DSTU_ERR_INVALID_KEY,
        }
    })
}

/// Copies `d`'s big-endian `DSTU_SIGN431_PRIVATE_KEY_BYTES`-byte encoding into `out`. **The caller
/// must `dstu_memzero()` this once done** - same gap `dstu_sign_key_bytes` has.
/// Returns `DSTU_OK`, or `DSTU_ERR_NULL_POINTER` for a NULL `key`/`out`.
///
/// # Safety
///
/// `out` must be valid for writes of `DSTU_SIGN431_PRIVATE_KEY_BYTES` bytes when non-null.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_sign431_key_bytes(
    key: *const DstuSigningKey431,
    out: *mut u8,
) -> DstuStatus {
    guard_status(|| {
        if key.is_null() || out.is_null() {
            return DstuStatus::DSTU_ERR_NULL_POINTER;
        }
        let key = unsafe { &*key };
        let bytes = key.0.to_bytes();
        let out = unsafe { std::slice::from_raw_parts_mut(out, DSTU_SIGN431_PRIVATE_KEY_BYTES) };
        out.copy_from_slice(&bytes[..]);
        DstuStatus::DSTU_OK
    })
}

/// Frees a signing key. NULL is a no-op.
///
/// # Safety
///
/// `key` must be either NULL or a pointer previously returned by `dstu_sign431_key_generate`/
/// `dstu_sign431_key_from_bytes`, not already freed - freeing an already-freed pointer is undefined behavior, not merely unsupported; this fn cannot detect or reject it.
#[no_mangle]
pub unsafe extern "C" fn dstu_sign431_key_free(key: *mut DstuSigningKey431) {
    guard_void(|| {
        if !key.is_null() {
            drop(unsafe { Box::from_raw(key) });
        }
    })
}

/// Opaque verifying-key (public key) handle.
pub struct DstuVerifyingKey431(VerifyingKey);

/// Derives the public verifying key for `key` - infallible. Returns NULL if `key` is NULL.
///
/// # Safety
///
/// `key` must be either NULL or a valid pointer from `dstu_sign431_key_generate`/
/// `dstu_sign431_key_from_bytes`.
#[no_mangle]
pub unsafe extern "C" fn dstu_sign431_verifying_key(
    key: *const DstuSigningKey431,
) -> *mut DstuVerifyingKey431 {
    guard_ptr(|| {
        if key.is_null() {
            return std::ptr::null_mut();
        }
        let key = unsafe { &*key };
        Box::into_raw(Box::new(DstuVerifyingKey431(key.0.verifying_key())))
    })
}

/// Copies the key's plain `x || y` `DSTU_SIGN431_PUBLIC_KEY_BYTES`-byte encoding into `out` (not
/// the DSTU 4145 standard's own compressed point encoding - see `crypto_sign`'s own module doc).
/// Returns `DSTU_OK`, or `DSTU_ERR_NULL_POINTER` for a NULL `key`/`out`.
///
/// # Safety
///
/// `out` must be valid for writes of `DSTU_SIGN431_PUBLIC_KEY_BYTES` bytes when non-null.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_verifying_key431_to_bytes(
    key: *const DstuVerifyingKey431,
    out: *mut u8,
) -> DstuStatus {
    guard_status(|| {
        if key.is_null() || out.is_null() {
            return DstuStatus::DSTU_ERR_NULL_POINTER;
        }
        let key = unsafe { &*key };
        let bytes = key.0.to_uncompressed_bytes();
        let out = unsafe { std::slice::from_raw_parts_mut(out, DSTU_SIGN431_PUBLIC_KEY_BYTES) };
        out.copy_from_slice(&bytes);
        DstuStatus::DSTU_OK
    })
}

/// Builds a verifying key from `DSTU_SIGN431_PUBLIC_KEY_BYTES` bytes of plain `x || y` encoding -
/// infallible, see this module's own top doc comment for why no on-curve check happens here.
/// Returns NULL if `bytes` is NULL.
///
/// # Safety
///
/// `bytes` must be valid for reads of `DSTU_SIGN431_PUBLIC_KEY_BYTES` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn dstu_verifying_key431_from_bytes(
    bytes: *const u8,
) -> *mut DstuVerifyingKey431 {
    guard_ptr(|| {
        if bytes.is_null() {
            return std::ptr::null_mut();
        }
        let mut arr = [0u8; DSTU_SIGN431_PUBLIC_KEY_BYTES];
        arr.copy_from_slice(unsafe {
            std::slice::from_raw_parts(bytes, DSTU_SIGN431_PUBLIC_KEY_BYTES)
        });
        Box::into_raw(Box::new(DstuVerifyingKey431(
            VerifyingKey::from_uncompressed_bytes(&arr),
        )))
    })
}

/// Frees a verifying key. NULL is a no-op.
///
/// # Safety
///
/// `key` must be either NULL or a pointer previously returned by `dstu_sign431_verifying_key`/
/// `dstu_verifying_key431_from_bytes`, not already freed - freeing an already-freed pointer is undefined behavior, not merely unsupported; this fn cannot detect or reject it.
#[no_mangle]
pub unsafe extern "C" fn dstu_verifying_key431_free(key: *mut DstuVerifyingKey431) {
    guard_void(|| {
        if !key.is_null() {
            drop(unsafe { Box::from_raw(key) });
        }
    })
}

/// Signs `message`, hashing it with Kupyna-384 internally and deriving the ephemeral nonce
/// deterministically, no RNG dependency. Returns `DSTU_OK`, or without writing `sig_out`:
/// `DSTU_ERR_INVALID_LENGTH` for an empty message (DSTU 4145 signs only a non-empty one, D-287),
/// `DSTU_ERR_NULL_POINTER` for a NULL `key`/`sig_out` or a NULL `message` with `message_len > 0`,
/// `DSTU_ERR_INVALID_ARGUMENT` if `sig_out` overlaps the message.
///
/// # Safety
///
/// `message` must be valid for reads of `message_len` bytes when non-null and `message_len > 0`;
/// `sig_out` must be valid for writes of `DSTU_SIGN431_SIGNATURE_BYTES` bytes when non-null.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_sign431(
    key: *const DstuSigningKey431,
    message: *const u8,
    message_len: usize,
    sig_out: *mut u8,
) -> DstuStatus {
    guard_status(|| {
        if overlaps(
            message.cast::<u8>(),
            message_len,
            sig_out.cast_const().cast::<u8>(),
            DSTU_SIGN431_SIGNATURE_BYTES,
        ) {
            return DstuStatus::DSTU_ERR_INVALID_ARGUMENT;
        }
        if key.is_null() || sig_out.is_null() {
            return DstuStatus::DSTU_ERR_NULL_POINTER;
        }
        let Some(message) = (unsafe { slice_from_raw(message, message_len) }) else {
            return DstuStatus::DSTU_ERR_NULL_POINTER;
        };
        let key = unsafe { &*key };
        let Ok(sig) = key.0.sign(message) else {
            return DstuStatus::DSTU_ERR_INVALID_LENGTH;
        };
        let sig_out =
            unsafe { std::slice::from_raw_parts_mut(sig_out, DSTU_SIGN431_SIGNATURE_BYTES) };
        sig_out.copy_from_slice(&sig.to_bytes());
        DstuStatus::DSTU_OK
    })
}

/// Signs an already-computed `DSTU_SIGN431_DIGEST_BYTES`-byte Kupyna-384 digest directly - for a
/// message hashed incrementally rather than held whole in memory. Returns `DSTU_OK`,
/// or without writing `sig_out`: `DSTU_ERR_NULL_POINTER` for a NULL argument,
/// `DSTU_ERR_INVALID_ARGUMENT` if `sig_out` overlaps the digest. An empty message cannot be noticed
/// here: check its length first.
///
/// # Safety
///
/// `digest` must be valid for reads of `DSTU_SIGN431_DIGEST_BYTES` bytes when non-null; `sig_out`
/// must be valid for writes of `DSTU_SIGN431_SIGNATURE_BYTES` bytes when non-null.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_sign431_digest(
    key: *const DstuSigningKey431,
    digest: *const u8,
    sig_out: *mut u8,
) -> DstuStatus {
    guard_status(|| {
        if overlaps(
            digest.cast::<u8>(),
            DSTU_SIGN431_DIGEST_BYTES,
            sig_out.cast_const().cast::<u8>(),
            DSTU_SIGN431_SIGNATURE_BYTES,
        ) {
            return DstuStatus::DSTU_ERR_INVALID_ARGUMENT;
        }
        if key.is_null() || digest.is_null() || sig_out.is_null() {
            return DstuStatus::DSTU_ERR_NULL_POINTER;
        }
        let mut d = [0u8; DSTU_SIGN431_DIGEST_BYTES];
        d.copy_from_slice(unsafe { std::slice::from_raw_parts(digest, DSTU_SIGN431_DIGEST_BYTES) });
        let key = unsafe { &*key };
        let sig = key.0.sign_digest(&d);
        let sig_out =
            unsafe { std::slice::from_raw_parts_mut(sig_out, DSTU_SIGN431_SIGNATURE_BYTES) };
        sig_out.copy_from_slice(&sig.to_bytes());
        DstuStatus::DSTU_OK
    })
}

/// Verifies `sig` over `message` under `key`. Returns `false` for a NULL `key`/`sig` (a misuse
/// case with no distinct code to report through a plain `bool`), a NULL `message` with
/// `message_len > 0`, an empty message, or an actual verification failure.
///
/// # Safety
///
/// `message` must be valid for reads of `message_len` bytes when non-null and `message_len > 0`;
/// `sig` must be valid for reads of `DSTU_SIGN431_SIGNATURE_BYTES` bytes when non-null.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_verify431(
    key: *const DstuVerifyingKey431,
    message: *const u8,
    message_len: usize,
    sig: *const u8,
) -> bool {
    guard_bool(|| {
        if key.is_null() || sig.is_null() {
            return false;
        }
        let Some(message) = (unsafe { slice_from_raw(message, message_len) }) else {
            return false;
        };
        let mut sig_bytes = [0u8; DSTU_SIGN431_SIGNATURE_BYTES];
        sig_bytes.copy_from_slice(unsafe {
            std::slice::from_raw_parts(sig, DSTU_SIGN431_SIGNATURE_BYTES)
        });
        let signature = Signature::from_bytes(&sig_bytes);
        let key = unsafe { &*key };
        key.0.verify(message, &signature)
    })
}

/// Verifies `sig` over an already-computed `DSTU_SIGN431_DIGEST_BYTES`-byte digest directly. Same
/// null-handling convention as [`dstu_verify431`]. An empty message cannot be noticed here: check its length first.
///
/// # Safety
///
/// `digest` must be valid for reads of `DSTU_SIGN431_DIGEST_BYTES` bytes when non-null; `sig` must
/// be valid for reads of `DSTU_SIGN431_SIGNATURE_BYTES` bytes when non-null.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_verify431_digest(
    key: *const DstuVerifyingKey431,
    digest: *const u8,
    sig: *const u8,
) -> bool {
    guard_bool(|| {
        if key.is_null() || digest.is_null() || sig.is_null() {
            return false;
        }
        let mut d = [0u8; DSTU_SIGN431_DIGEST_BYTES];
        d.copy_from_slice(unsafe { std::slice::from_raw_parts(digest, DSTU_SIGN431_DIGEST_BYTES) });
        let mut sig_bytes = [0u8; DSTU_SIGN431_SIGNATURE_BYTES];
        sig_bytes.copy_from_slice(unsafe {
            std::slice::from_raw_parts(sig, DSTU_SIGN431_SIGNATURE_BYTES)
        });
        let signature = Signature::from_bytes(&sig_bytes);
        let key = unsafe { &*key };
        key.0.verify_digest(&d, &signature)
    })
}
