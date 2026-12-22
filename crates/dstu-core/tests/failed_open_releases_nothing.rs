//! CWE-354/CWE-200: a buffer handed to an authenticated decryption that fails holds no plaintext
//! afterwards, whichever half of the input was wrong (RFC 5116 section 2.2: only FAIL is returned).

use dstu_core::hazmat::kalyna_ccm::{
    Kalyna128_128Ccm, Kalyna128_256Ccm, Kalyna256_256Ccm, Kalyna256_512Ccm, Kalyna512_512Ccm,
};
use dstu_core::hazmat::kalyna_gcm::{
    Kalyna128_128Gcm, Kalyna128_256Gcm, Kalyna256_256Gcm, Kalyna256_512Gcm, Kalyna512_512Gcm,
};
use dstu_core::hazmat::kalyna_kw::Kalyna256_256Kw;

/// Two blocks of the widest variant and a partial one.
const PLAINTEXT: [u8; 150] = [0x5a; 150];

macro_rules! gcm {
    ($($name:ident, $cipher:ident, $key:literal, $block:literal;)*) => {$(
        #[test]
        fn $name() {
            let cipher = $cipher::new(&[1; $key]);
            let mut ciphertext = PLAINTEXT;
            let tag = cipher.encrypt(&[2; $block], b"aad", &PLAINTEXT, &mut ciphertext)
                .expect("valid lengths");
            for damage_tag in [true, false] {
                let (mut c, mut t) = (ciphertext, tag);
                if damage_tag {
                    t[$block - 1] ^= 1;
                } else {
                    c[149] ^= 1;
                }
                let mut out = [0xEE; 150];
                assert!(cipher.decrypt(&[2; $block], b"aad", &c, &t, &mut out).is_err());
                assert_eq!(out, [0; 150], "tag damaged: {damage_tag}");
            }
        }
    )*};
}

gcm! {
    gcm_128_128, Kalyna128_128Gcm, 16, 16;
    gcm_128_256, Kalyna128_256Gcm, 32, 16;
    gcm_256_256, Kalyna256_256Gcm, 32, 32;
    gcm_256_512, Kalyna256_512Gcm, 64, 32;
    gcm_512_512, Kalyna512_512Gcm, 64, 64;
}

macro_rules! ccm {
    ($($name:ident, $cipher:ident, $key:literal, $block:literal;)*) => {$(
        #[test]
        fn $name() {
            let cipher = $cipher::new(&[1; $key]);
            let mut ciphertext = PLAINTEXT;
            let tag = cipher
                .seal_in_place(&[2; $block], b"aad", &mut ciphertext)
                .expect("valid lengths");
            for damage_tag in [true, false] {
                let (mut c, mut t) = (ciphertext, tag);
                if damage_tag {
                    t[0] ^= 1;
                } else {
                    c[149] ^= 1;
                }
                assert!(cipher.open_in_place(&[2; $block], b"aad", &mut c, &t).is_err());
                assert_eq!(c, [0; 150], "tag damaged: {damage_tag}");
            }
        }
    )*};
}

ccm! {
    ccm_128_128, Kalyna128_128Ccm, 16, 16;
    ccm_128_256, Kalyna128_256Ccm, 32, 16;
    ccm_256_256, Kalyna256_256Ccm, 32, 32;
    ccm_256_512, Kalyna256_512Ccm, 64, 32;
    ccm_512_512, Kalyna512_512Ccm, 64, 64;
}

#[test]
fn kw_leaves_the_output_as_it_was() {
    let mut wrapped = [0u8; 96];
    Kalyna256_256Kw::wrap(&[1; 32], &[0x5a; 64], &mut wrapped).expect("valid lengths");
    wrapped[95] ^= 1;
    let mut out = [0xEE; 64];
    assert!(Kalyna256_256Kw::unwrap(&[1; 32], &wrapped, &mut out).is_err());
    assert_eq!(out, [0xEE; 64]);
}

/// `pull` writes into the caller's buffer, so the same holds one layer up.
#[cfg(feature = "std")]
#[test]
fn secretstream_pull() {
    use dstu_core::crypto_secretstream::{Key, PullState, PushState, Tag};
    let key = Key::from_bytes([3; 32]);
    let (mut push, header) = PushState::init(&key).expect("OS CSPRNG available in tests");
    let mut ciphertext = PLAINTEXT;
    let auth_tag = push
        .push(Tag::Message, &PLAINTEXT, &mut ciphertext)
        .expect("a fresh state");
    for damage_tag in [true, false] {
        let (mut c, mut t) = (ciphertext, auth_tag);
        if damage_tag {
            t[15] ^= 1;
        } else {
            c[0] ^= 1;
        }
        let mut out = [0xEE; 150];
        let mut pull = PullState::init(&key, &header);
        assert!(pull.pull(Tag::Message.to_byte(), &c, &t, &mut out).is_err());
        assert_eq!(out, [0; 150], "tag damaged: {damage_tag}");
    }
}
