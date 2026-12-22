//! T-244(b): an input and an output buffer that share bytes are refused before any slice is formed
//! (a `&[u8]` and a `&mut [u8]` over the same memory is undefined behaviour). Status-returning
//! functions give `DSTU_ERR_INVALID_ARGUMENT`; `void` ones return without writing. Run under Miri:
//! these calls must not form an aliasing pair even on the refused path.

use dstu_core_capi::generichash::*;
use dstu_core_capi::secretbox::*;
use dstu_core_capi::secretstream::*;
use dstu_core_capi::sign::*;
use dstu_core_capi::sign257::*;
use dstu_core_capi::sign431::*;
use dstu_core_capi::DstuStatus;
use std::ptr;

#[test]
fn in_place_secretbox_seal_is_refused() {
    let mut key = ptr::null_mut();
    assert_eq!(
        unsafe { dstu_secretbox_key_generate(&mut key) },
        DstuStatus::DSTU_OK
    );
    let mut buf = vec![7u8; 256];
    let mut sealed_len = 0usize;
    let status = unsafe {
        dstu_secretbox_seal(
            key,
            buf.as_ptr(),
            16,
            buf.as_mut_ptr(),
            buf.len(),
            &mut sealed_len,
        )
    };
    assert_eq!(status, DstuStatus::DSTU_ERR_INVALID_ARGUMENT);
    assert!(buf.iter().all(|&b| b == 7), "nothing was written");

    // Adjacent, non-overlapping halves of one allocation are fine.
    let (input, output) = buf.split_at_mut(16);
    let status = unsafe {
        dstu_secretbox_seal(
            key,
            input.as_ptr(),
            input.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut sealed_len,
        )
    };
    assert_eq!(status, DstuStatus::DSTU_OK);
    unsafe { dstu_secretbox_key_free(key) };
}

#[test]
fn overlapping_codec_feed_is_refused() {
    let key = unsafe { dstu_secretstream_key_from_bytes([1u8; 32].as_ptr()) };
    let dec = unsafe { dstu_secretstream_file_decryptor_new(key) };
    let mut buf = vec![2u8; DSTU_SECRETSTREAM_CHUNK_BYTES];
    let mut n = 0usize;
    let status = unsafe {
        dstu_secretstream_file_decryptor_feed(
            dec,
            buf.as_ptr(),
            1,
            buf.as_mut_ptr(),
            buf.len(),
            &mut n,
        )
    };
    assert_eq!(status, DstuStatus::DSTU_ERR_INVALID_ARGUMENT);
    assert_eq!(
        unsafe { dstu_secretstream_file_decryptor_next_len(dec) },
        1,
        "a refused call does not advance the decryptor"
    );
    unsafe { dstu_secretstream_file_decryptor_free(dec) };
    unsafe { dstu_secretstream_key_free(key) };
}

#[test]
fn overlapping_void_hash_leaves_the_output_untouched() {
    let mut buf = vec![9u8; DSTU_GENERICHASH_256_BYTES + 8];
    unsafe { dstu_generichash_256(buf.as_ptr(), 8, buf.as_mut_ptr().add(4)) };
    assert!(buf.iter().all(|&b| b == 9));
}

/// T-356: every signing function says why it did not sign, and leaves `sig_out` as it was.
macro_rules! refused_signing_is_reported {
    ($test:ident, $from_bytes:ident, $free:ident, $sign:ident, $sign_digest:ident, $key:ident, $key_len:ident, $digest_len:ident, $sig_len:ident) => {
        #[test]
        fn $test() {
            let mut scalar = [0u8; $key_len];
            scalar[$key_len - 1] = 1;
            let mut key: *mut $key = ptr::null_mut();
            assert_eq!(
                unsafe { $from_bytes(scalar.as_ptr(), &mut key) },
                DstuStatus::DSTU_OK
            );
            let digest = [3u8; $digest_len];
            let mut sig = [9u8; $sig_len];
            let null_pointer = DstuStatus::DSTU_ERR_NULL_POINTER;

            let no_key = unsafe { $sign_digest(ptr::null(), digest.as_ptr(), sig.as_mut_ptr()) };
            assert_eq!(no_key, null_pointer);
            let no_digest = unsafe { $sign_digest(key, ptr::null(), sig.as_mut_ptr()) };
            assert_eq!(no_digest, null_pointer);
            let no_output = unsafe { $sign_digest(key, digest.as_ptr(), ptr::null_mut()) };
            assert_eq!(no_output, null_pointer);
            let no_message = unsafe { $sign(key, ptr::null(), 1, sig.as_mut_ptr()) };
            assert_eq!(no_message, null_pointer);
            assert!(sig.iter().all(|&b| b == 9));

            let mut shared = [9u8; $digest_len + $sig_len];
            let output = unsafe { shared.as_mut_ptr().add($digest_len - 1) };
            let digest_overlap = unsafe { $sign_digest(key, shared.as_ptr(), output) };
            assert_eq!(digest_overlap, DstuStatus::DSTU_ERR_INVALID_ARGUMENT);
            let message_overlap = unsafe { $sign(key, shared.as_ptr(), $digest_len, output) };
            assert_eq!(message_overlap, DstuStatus::DSTU_ERR_INVALID_ARGUMENT);
            assert!(shared.iter().all(|&b| b == 9));

            unsafe { $free(key) };
        }
    };
}

refused_signing_is_reported!(
    refused_signing_is_reported,
    dstu_sign_key_from_bytes,
    dstu_sign_key_free,
    dstu_sign,
    dstu_sign_digest,
    DstuSigningKey,
    DSTU_SIGN_PRIVATE_KEY_BYTES,
    DSTU_SIGN_DIGEST_BYTES,
    DSTU_SIGN_SIGNATURE_BYTES
);
refused_signing_is_reported!(
    refused_signing257_is_reported,
    dstu_sign257_key_from_bytes,
    dstu_sign257_key_free,
    dstu_sign257,
    dstu_sign257_digest,
    DstuSigningKey257,
    DSTU_SIGN257_PRIVATE_KEY_BYTES,
    DSTU_SIGN257_DIGEST_BYTES,
    DSTU_SIGN257_SIGNATURE_BYTES
);
refused_signing_is_reported!(
    refused_signing431_is_reported,
    dstu_sign431_key_from_bytes,
    dstu_sign431_key_free,
    dstu_sign431,
    dstu_sign431_digest,
    DstuSigningKey431,
    DSTU_SIGN431_PRIVATE_KEY_BYTES,
    DSTU_SIGN431_DIGEST_BYTES,
    DSTU_SIGN431_SIGNATURE_BYTES
);
