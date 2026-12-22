//! T-357: a function that did not write its output says so. Each one here used to return nothing,
//! so for the caller a refused call looked like a finished one.

use dstu_core_capi::auth::*;
use dstu_core_capi::box384::*;
use dstu_core_capi::box512::*;
use dstu_core_capi::crypto_box::*;
use dstu_core_capi::generichash::*;
use dstu_core_capi::kdf::*;
use dstu_core_capi::secretbox::*;
use dstu_core_capi::secretstream::*;
use dstu_core_capi::sign::*;
use dstu_core_capi::sign257::*;
use dstu_core_capi::sign431::*;
use dstu_core_capi::stream::*;
use dstu_core_capi::DstuStatus;
use std::ptr;

const NULL_POINTER: DstuStatus = DstuStatus::DSTU_ERR_NULL_POINTER;
const OVERLAP: DstuStatus = DstuStatus::DSTU_ERR_INVALID_ARGUMENT;

/// `$key` is a live handle; it is freed here. The result is what the exporter wrote for it.
macro_rules! assert_exporter_refuses_null {
    ($export:ident, $len:ident, $free:ident, $key:expr) => {{
        let mut out = [9u8; $len];
        assert_eq!(
            unsafe { $export(ptr::null(), out.as_mut_ptr()) },
            NULL_POINTER,
            concat!(stringify!($export), " without a key")
        );
        assert!(out.iter().all(|&b| b == 9));
        let key = $key;
        assert!(!key.is_null());
        assert_eq!(
            unsafe { $export(key, ptr::null_mut()) },
            NULL_POINTER,
            concat!(stringify!($export), " without an output")
        );
        assert_eq!(
            unsafe { $export(key, out.as_mut_ptr()) },
            DstuStatus::DSTU_OK
        );
        unsafe { $free(key) };
        out
    }};
}

/// A key handle through an out-parameter.
macro_rules! made_by {
    ($make:ident $(, $bytes:expr)?) => {{
        let mut key = ptr::null_mut();
        assert_eq!(
            unsafe { $make($($bytes.as_ptr(),)? &mut key) },
            DstuStatus::DSTU_OK
        );
        key
    }};
}

fn scalar_one<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    bytes[N - 1] = 1;
    bytes
}

#[test]
#[rustfmt::skip]
fn key_exporters_write_the_key_or_report_null() {
    let written = assert_exporter_refuses_null!(dstu_auth_key_bytes, DSTU_AUTH_KEY_BYTES, dstu_auth_key_free,
        unsafe { dstu_auth_key_from_bytes([1u8; DSTU_AUTH_KEY_BYTES].as_ptr()) });
    assert_eq!(written, [1u8; DSTU_AUTH_KEY_BYTES]);
    let written = assert_exporter_refuses_null!(dstu_kdf_master_key_bytes, DSTU_KDF_KEY_BYTES, dstu_kdf_master_key_free,
        unsafe { dstu_kdf_master_key_from_bytes([1u8; DSTU_KDF_KEY_BYTES].as_ptr()) });
    assert_eq!(written, [1u8; DSTU_KDF_KEY_BYTES]);
    let written = assert_exporter_refuses_null!(dstu_secretbox_key_bytes, DSTU_SECRETBOX_KEY_BYTES, dstu_secretbox_key_free,
        unsafe { dstu_secretbox_key_from_bytes([1u8; DSTU_SECRETBOX_KEY_BYTES].as_ptr()) });
    assert_eq!(written, [1u8; DSTU_SECRETBOX_KEY_BYTES]);
    let written = assert_exporter_refuses_null!(dstu_secretstream_key_bytes, DSTU_SECRETSTREAM_KEY_BYTES, dstu_secretstream_key_free,
        unsafe { dstu_secretstream_key_from_bytes([1u8; DSTU_SECRETSTREAM_KEY_BYTES].as_ptr()) });
    assert_eq!(written, [1u8; DSTU_SECRETSTREAM_KEY_BYTES]);
    let written = assert_exporter_refuses_null!(dstu_stream_key_bytes, DSTU_STREAM_KEY_BYTES, dstu_stream_key_free,
        unsafe { dstu_stream_key_from_bytes([1u8; DSTU_STREAM_KEY_BYTES].as_ptr()) });
    assert_eq!(written, [1u8; DSTU_STREAM_KEY_BYTES]);

    let written = assert_exporter_refuses_null!(dstu_sign_key_bytes, DSTU_SIGN_PRIVATE_KEY_BYTES, dstu_sign_key_free,
        made_by!(dstu_sign_key_from_bytes, scalar_one::<DSTU_SIGN_PRIVATE_KEY_BYTES>()));
    assert_eq!(written, scalar_one::<DSTU_SIGN_PRIVATE_KEY_BYTES>());
    let written = assert_exporter_refuses_null!(dstu_sign257_key_bytes, DSTU_SIGN257_PRIVATE_KEY_BYTES, dstu_sign257_key_free,
        made_by!(dstu_sign257_key_from_bytes, scalar_one::<DSTU_SIGN257_PRIVATE_KEY_BYTES>()));
    assert_eq!(written, scalar_one::<DSTU_SIGN257_PRIVATE_KEY_BYTES>());
    let written = assert_exporter_refuses_null!(dstu_sign431_key_bytes, DSTU_SIGN431_PRIVATE_KEY_BYTES, dstu_sign431_key_free,
        made_by!(dstu_sign431_key_from_bytes, scalar_one::<DSTU_SIGN431_PRIVATE_KEY_BYTES>()));
    assert_eq!(written, scalar_one::<DSTU_SIGN431_PRIVATE_KEY_BYTES>());
    let written = assert_exporter_refuses_null!(dstu_verifying_key_to_bytes, DSTU_SIGN_PUBLIC_KEY_BYTES, dstu_verifying_key_free,
        unsafe { dstu_verifying_key_from_bytes([1u8; DSTU_SIGN_PUBLIC_KEY_BYTES].as_ptr()) });
    assert_eq!(written, [1u8; DSTU_SIGN_PUBLIC_KEY_BYTES]);
    let written = assert_exporter_refuses_null!(dstu_verifying_key257_to_bytes, DSTU_SIGN257_PUBLIC_KEY_BYTES, dstu_verifying_key257_free,
        unsafe { dstu_verifying_key257_from_bytes([1u8; DSTU_SIGN257_PUBLIC_KEY_BYTES].as_ptr()) });
    assert_eq!(written, [1u8; DSTU_SIGN257_PUBLIC_KEY_BYTES]);
    let written = assert_exporter_refuses_null!(dstu_verifying_key431_to_bytes, DSTU_SIGN431_PUBLIC_KEY_BYTES, dstu_verifying_key431_free,
        unsafe { dstu_verifying_key431_from_bytes([1u8; DSTU_SIGN431_PUBLIC_KEY_BYTES].as_ptr()) });
    assert_eq!(written, [1u8; DSTU_SIGN431_PUBLIC_KEY_BYTES]);
}

/// A box public key is derived from the secret one here.
macro_rules! box_key_exporters_report_null {
    ($test:ident, $generate:ident, $public_key:ident, $secret_bytes:ident, $secret_len:ident, $secret_free:ident, $public_bytes:ident, $public_len:ident, $public_free:ident) => {
        #[test]
        #[cfg_attr(
            miri,
            ignore = "the scalar multiplication behind a box public key is too slow under Miri"
        )]
        fn $test() {
            let secret = made_by!($generate);
            let public = unsafe { $public_key(secret) };
            let public =
                assert_exporter_refuses_null!($public_bytes, $public_len, $public_free, public);
            let secret =
                assert_exporter_refuses_null!($secret_bytes, $secret_len, $secret_free, secret);
            assert_ne!(public, [9u8; $public_len]);
            assert_ne!(secret, [9u8; $secret_len]);
        }
    };
}

box_key_exporters_report_null!(
    box_key_exporters_report_null,
    dstu_box_secretkey_generate,
    dstu_box_secretkey_public_key,
    dstu_box_secretkey_bytes,
    DSTU_BOX_SECRETKEY_BYTES,
    dstu_box_secretkey_free,
    dstu_box_publickey_bytes,
    DSTU_BOX_PUBLICKEY_BYTES,
    dstu_box_publickey_free
);
box_key_exporters_report_null!(
    box384_key_exporters_report_null,
    dstu_box384_secretkey_generate,
    dstu_box384_secretkey_public_key,
    dstu_box384_secretkey_bytes,
    DSTU_BOX384_SECRETKEY_BYTES,
    dstu_box384_secretkey_free,
    dstu_box384_publickey_bytes,
    DSTU_BOX384_PUBLICKEY_BYTES,
    dstu_box384_publickey_free
);
box_key_exporters_report_null!(
    box512_key_exporters_report_null,
    dstu_box512_secretkey_generate,
    dstu_box512_secretkey_public_key,
    dstu_box512_secretkey_bytes,
    DSTU_BOX512_SECRETKEY_BYTES,
    dstu_box512_secretkey_free,
    dstu_box512_publickey_bytes,
    DSTU_BOX512_PUBLICKEY_BYTES,
    dstu_box512_publickey_free
);

#[test]
fn auth_reports_null_and_overlap() {
    let key = unsafe { dstu_auth_key_from_bytes([1u8; DSTU_AUTH_KEY_BYTES].as_ptr()) };
    let message = [3u8; 8];
    let mut tag = [9u8; DSTU_AUTH_TAG_BYTES];
    let out = tag.as_mut_ptr();
    unsafe {
        assert_eq!(
            dstu_auth(ptr::null(), message.as_ptr(), 8, out),
            NULL_POINTER
        );
        assert_eq!(dstu_auth(key, ptr::null(), 8, out), NULL_POINTER);
        assert_eq!(
            dstu_auth(key, message.as_ptr(), 8, ptr::null_mut()),
            NULL_POINTER
        );
    }
    assert!(tag.iter().all(|&b| b == 9));

    let mut shared = [9u8; DSTU_AUTH_TAG_BYTES + 8];
    let out = unsafe { shared.as_mut_ptr().add(4) };
    assert_eq!(unsafe { dstu_auth(key, shared.as_ptr(), 8, out) }, OVERLAP);
    assert!(shared.iter().all(|&b| b == 9));

    assert_eq!(
        unsafe { dstu_auth(key, ptr::null(), 0, tag.as_mut_ptr()) },
        DstuStatus::DSTU_OK,
        "an empty message is a valid one, and its pointer may be NULL"
    );
    unsafe { dstu_auth_key_free(key) };
}

#[test]
fn kdf_reports_null_and_overlap() {
    let key = unsafe { dstu_kdf_master_key_from_bytes([1u8; DSTU_KDF_KEY_BYTES].as_ptr()) };
    let context = [3u8; DSTU_KDF_CONTEXT_BYTES];
    let mut subkey = [9u8; DSTU_KDF_SUBKEY_BYTES];
    let out = subkey.as_mut_ptr();
    unsafe {
        assert_eq!(
            dstu_kdf_derive_subkey(ptr::null(), 0, context.as_ptr(), out),
            NULL_POINTER
        );
        assert_eq!(
            dstu_kdf_derive_subkey(key, 0, ptr::null(), out),
            NULL_POINTER
        );
        assert_eq!(
            dstu_kdf_derive_subkey(key, 0, context.as_ptr(), ptr::null_mut()),
            NULL_POINTER
        );
    }
    assert!(subkey.iter().all(|&b| b == 9));

    let mut shared = [9u8; DSTU_KDF_CONTEXT_BYTES + DSTU_KDF_SUBKEY_BYTES];
    let out = unsafe { shared.as_mut_ptr().add(DSTU_KDF_CONTEXT_BYTES - 1) };
    assert_eq!(
        unsafe { dstu_kdf_derive_subkey(key, 0, shared.as_ptr(), out) },
        OVERLAP
    );
    assert!(shared.iter().all(|&b| b == 9));
    unsafe { dstu_kdf_master_key_free(key) };
}

macro_rules! hash_reports_every_refusal {
    ($test:ident, $hash:ident, $len:ident, $new:ident, $update:ident, $finalize:ident, $free:ident) => {
        #[test]
        fn $test() {
            let data = [3u8; 8];
            let mut digest = [9u8; $len];
            let no_message = unsafe { $hash(ptr::null(), 8, digest.as_mut_ptr()) };
            assert_eq!(no_message, NULL_POINTER);
            assert!(digest.iter().all(|&b| b == 9));
            let no_output = unsafe { $hash(data.as_ptr(), 8, ptr::null_mut()) };
            assert_eq!(no_output, NULL_POINTER);

            let mut shared = [9u8; $len + 8];
            let out = unsafe { shared.as_mut_ptr().add(4) };
            assert_eq!(unsafe { $hash(shared.as_ptr(), 8, out) }, OVERLAP);
            assert!(shared.iter().all(|&b| b == 9));

            let no_hasher = unsafe { $update(ptr::null_mut(), data.as_ptr(), 8) };
            assert_eq!(no_hasher, NULL_POINTER);
            let hasher = $new();
            unsafe {
                assert_eq!($update(hasher, data.as_ptr(), 8), DstuStatus::DSTU_OK);
                assert_eq!($update(hasher, ptr::null(), 8), NULL_POINTER);
                assert_eq!($update(hasher, ptr::null(), 0), DstuStatus::DSTU_OK);
                assert_eq!($finalize(hasher, digest.as_mut_ptr()), DstuStatus::DSTU_OK);
            }
            let mut whole = [0u8; $len];
            let status = unsafe { $hash(data.as_ptr(), 8, whole.as_mut_ptr()) };
            assert_eq!(status, DstuStatus::DSTU_OK);
            assert_eq!(digest, whole, "a refused update adds nothing to the hash");

            let after_the_end = unsafe { $update(hasher, data.as_ptr(), 8) };
            assert_eq!(after_the_end, DstuStatus::DSTU_ERR_FINALIZED);
            let both = unsafe { $update(hasher, ptr::null(), 8) };
            assert_eq!(
                both, NULL_POINTER,
                "argument errors come before state errors"
            );
            unsafe { $free(hasher) };
        }
    };
}

hash_reports_every_refusal!(
    hash_256_reports_every_refusal,
    dstu_generichash_256,
    DSTU_GENERICHASH_256_BYTES,
    dstu_kupyna256_hasher_new,
    dstu_kupyna256_hasher_update,
    dstu_kupyna256_hasher_finalize,
    dstu_kupyna256_hasher_free
);
hash_reports_every_refusal!(
    hash_384_reports_every_refusal,
    dstu_generichash_384,
    DSTU_GENERICHASH_384_BYTES,
    dstu_kupyna384_hasher_new,
    dstu_kupyna384_hasher_update,
    dstu_kupyna384_hasher_finalize,
    dstu_kupyna384_hasher_free
);
hash_reports_every_refusal!(
    hash_512_reports_every_refusal,
    dstu_generichash_512,
    DSTU_GENERICHASH_512_BYTES,
    dstu_kupyna512_hasher_new,
    dstu_kupyna512_hasher_update,
    dstu_kupyna512_hasher_finalize,
    dstu_kupyna512_hasher_free
);
