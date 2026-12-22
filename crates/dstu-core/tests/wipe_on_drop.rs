//! T-353: every type that holds a secret leaves none of it in memory when it is dropped
//! (docs/SECURITY.md, "All key-material types implement `Zeroize` / `ZeroizeOnDrop`").
//!
//! The value is moved into a zeroed buffer this test owns and dropped in place, so its bytes can
//! still be read afterwards. A key, a round key or a cipher state is random-looking, so the check
//! needs no knowledge of the layout: no eight-byte word of that kind may survive the drop. Lengths,
//! counters and flags may. It says nothing about copies the compiler left on the stack.
//!
//! Not run under Miri: reading a value's padding is undefined there, and what is tested is a memory
//! image, not a language rule.
#![cfg(all(feature = "std", not(miri)))]
#![allow(deprecated)] // crypto_sign (m=163) is deprecated (T-334) and still holds a key.

use core::mem::{size_of, MaybeUninit};
use dstu_core::{
    crypto_auth, crypto_box, crypto_box384, crypto_box512, crypto_kdf, crypto_secretbox,
    crypto_secretstream, crypto_sign, crypto_sign257, crypto_sign431, crypto_stream,
    hazmat::{
        dstu9041::{message, message384, message512},
        kalyna::{
            Kalyna128_128ExpandedKey, Kalyna128_256ExpandedKey, Kalyna256_256ExpandedKey,
            Kalyna256_512ExpandedKey, Kalyna512_512ExpandedKey,
        },
        kupyna::{Kupyna256Hasher, Kupyna384Hasher, Kupyna512Hasher},
        strumok::{Strumok256, Strumok512},
    },
    key_line::{decode, encode, KeyKind},
};

/// Bytes with no repeat inside any eight, as a real key has.
fn secret<const N: usize>() -> [u8; N] {
    core::array::from_fn(|i| u8::try_from((i * 37 + 11) % 251).expect("below 251"))
}

/// The same with a zero first and last byte: below every curve order, whichever end is the high one.
fn scalar<const N: usize>() -> [u8; N] {
    let mut s = secret::<N>();
    (s[0], s[N - 1]) = (0, 0);
    s
}

fn random_looking(word: &[u8]) -> bool {
    let mut w = word.to_vec();
    w.sort_unstable();
    w.dedup();
    w.len() >= 6
}

/// The number of random-looking words of `T` before the drop, and the offset and bytes of each one
/// unchanged after it.
fn words_before_and_left<T>(value: T) -> (usize, Vec<(usize, Vec<u8>)>) {
    let mut slot = Box::new(MaybeUninit::<T>::zeroed());
    let p = slot.as_mut_ptr();
    // SAFETY: `p` points to `size_of::<T>()` zeroed bytes owned by `slot`, which outlives every
    // read; `MaybeUninit` never drops its content, so `T` is dropped exactly once.
    let image = || unsafe { core::slice::from_raw_parts(p.cast::<u8>(), size_of::<T>()).to_vec() };
    let before = {
        unsafe { p.write(value) };
        image()
    };
    unsafe { p.drop_in_place() };
    let after = image();
    let words = |at: &usize| random_looking(&before[*at..*at + 8]);
    let all: Vec<usize> = (0..before.len() / 8).map(|i| i * 8).filter(words).collect();
    let left = all
        .iter()
        .copied()
        .filter(|&at| before[at..at + 8] == after[at..at + 8])
        .map(|at| (at, after[at..at + 8].to_vec()))
        .collect();
    (all.len(), left)
}

/// `seen`: at least how many such words the type must hold before the drop, so that a type whose
/// secret the check cannot see fails instead of passing. `may_stay`: how many may be left after it.
#[track_caller]
fn wiped_but<T>(name: &str, value: T, seen: usize, may_stay: usize) {
    let (before, left) = words_before_and_left(value);
    assert!(
        before >= seen,
        "{name}: only {before} words seen before the drop"
    );
    assert!(
        left.len() <= may_stay,
        "{name}: words at {left:?} survive the drop"
    );
}

#[track_caller]
fn wiped<T>(name: &str, value: T, secret: usize) {
    wiped_but(name, value, secret, 0);
}

#[test]
fn the_check_sees_a_secret_that_is_not_wiped() {
    let (seen, left) = words_before_and_left(secret::<32>());
    assert_eq!((seen, left.len()), (4, 4));
}

#[test]
fn every_key_type_is_wiped_on_drop() {
    wiped(
        "crypto_auth::Key",
        crypto_auth::Key::from_bytes(secret()),
        4,
    );
    wiped(
        "crypto_kdf::MasterKey",
        crypto_kdf::MasterKey::from_bytes(secret()),
        4,
    );
    wiped(
        "crypto_secretbox::SecretKey",
        crypto_secretbox::SecretKey::from_bytes(secret()),
        4,
    );
    wiped(
        "crypto_stream::Key",
        crypto_stream::Key::from_bytes(secret()),
        4,
    );
    wiped(
        "crypto_secretstream::Key",
        crypto_secretstream::Key::from_bytes(secret()),
        4,
    );
    // The two coordinates of the public point stay: they are not secret.
    wiped_but(
        "crypto_box::SecretKey",
        crypto_box::SecretKey::from_bytes(&scalar()).expect("in range"),
        12,
        8,
    );
    wiped_but(
        "crypto_box384::SecretKey",
        crypto_box384::SecretKey::from_bytes(&scalar()).expect("in range"),
        18,
        12,
    );
    wiped_but(
        "crypto_box512::SecretKey",
        crypto_box512::SecretKey::from_bytes(&scalar()).expect("in range"),
        24,
        16,
    );
    wiped(
        "crypto_sign::SigningKey",
        crypto_sign::SigningKey::from_bytes(&scalar()).expect("in range"),
        2,
    );
    wiped(
        "crypto_sign257::SigningKey",
        crypto_sign257::SigningKey::from_bytes(&scalar()).expect("in range"),
        3,
    );
    wiped(
        "crypto_sign431::SigningKey",
        crypto_sign431::SigningKey::from_bytes(&scalar()).expect("in range"),
        5,
    );
}

#[test]
fn every_dstu9041_message_is_wiped_on_drop() {
    macro_rules! message {
        ($m:ident) => {
            let m = $m::Message {
                hash_id: 1,
                bit_length: 8,
                m_tilde: secret(),
            };
            let words = m.m_tilde.len() / 8;
            wiped(concat!(stringify!($m), "::Message"), m, words - 1);
        };
    }
    message!(message);
    message!(message384);
    message!(message512);
}

#[test]
fn every_stream_state_is_wiped_on_drop() {
    use crypto_secretstream::{FileDecryptor, FileEncryptor, Key, PullState, PushState};
    let key = Key::from_bytes(secret());
    let (push, header) = PushState::init(&key).expect("rng");
    // One word is the finished flag and its padding, which holds whatever the stack held.
    wiped_but("PushState", push, 3, 1);
    wiped_but("PullState", PullState::init(&key, &header), 3, 1);
    wiped_but(
        "FileEncryptor",
        FileEncryptor::init(&key).expect("rng").0,
        3,
        1,
    );

    // The master key stays in it only until the header is read. There is no `PullState` yet, and its
    // place holds whatever the stack held, so count the words the drop wipes, not the ones left.
    let (before, left) = words_before_and_left(FileDecryptor::new(&key));
    let wiped_words = before - left.len();
    assert!(
        wiped_words >= 4,
        "FileDecryptor before the header: {wiped_words} words wiped"
    );

    // One that holds the plaintext of a verified final record it has not released yet.
    let (mut enc, prefix) = FileEncryptor::init(&key).expect("rng");
    let message = secret::<200>();
    let mut file = prefix.to_vec();
    let mut record = [0u8; crypto_secretstream::MAX_RECORD_BYTES];
    let n = enc.seal_final(&message, &mut record).expect("seal");
    file.extend_from_slice(&record[..n]);
    let mut dec = FileDecryptor::new(&key);
    let mut out = [0u8; crypto_secretstream::CHUNK_BYTES];
    let mut rest = &file[..];
    while !rest.is_empty() {
        let (now, later) = rest.split_at(dec.next_len());
        dec.feed(now, &mut out).expect("feed");
        rest = later;
    }
    // Three words are no secret: the finished flag, and the two of `State`, a tag and a length. Their
    // padding holds whatever the stack held. The smallest secret here, a 32-byte key, is four words.
    // Fewer bytes of the plaintext would fit in that allowance, so look for them by value.
    let (before, left) = words_before_and_left(dec);
    assert!(before >= 25, "only {before} words seen before the drop");
    assert!(left.len() <= 3, "words at {left:?} survive the drop");
    assert!(
        !left
            .iter()
            .any(|(_, word)| message.chunks(8).any(|m| m == word)),
        "plaintext survives the drop: {left:?}"
    );
}

#[test]
fn every_cipher_and_hash_state_is_wiped_on_drop() {
    // At least the 11 round keys of the shortest variant, 16 bytes each, and their inverses.
    wiped(
        "Kalyna128_128ExpandedKey",
        Kalyna128_128ExpandedKey::new(&secret()),
        30,
    );
    wiped(
        "Kalyna128_256ExpandedKey",
        Kalyna128_256ExpandedKey::new(&secret()),
        30,
    );
    wiped(
        "Kalyna256_256ExpandedKey",
        Kalyna256_256ExpandedKey::new(&secret()),
        60,
    );
    wiped(
        "Kalyna256_512ExpandedKey",
        Kalyna256_512ExpandedKey::new(&secret()),
        60,
    );
    wiped(
        "Kalyna512_512ExpandedKey",
        Kalyna512_512ExpandedKey::new(&secret()),
        120,
    );
    wiped("Strumok256", Strumok256::new(&secret(), &secret()), 14);
    wiped("Strumok512", Strumok512::new(&secret(), &secret()), 14);
    let mut h256 = Kupyna256Hasher::new();
    h256.update(&secret::<100>());
    wiped("Kupyna256Hasher", h256, 10);
    let mut h384 = Kupyna384Hasher::new();
    h384.update(&secret::<200>());
    wiped("Kupyna384Hasher", h384, 20);
    let mut h512 = Kupyna512Hasher::new();
    h512.update(&secret::<200>());
    wiped("Kupyna512Hasher", h512, 20);
}

#[test]
fn both_forms_of_a_key_line_are_wiped_on_drop() {
    let line = encode(KeyKind::Sign431Secret, &secret::<54>()).expect("54 bytes");
    let raw = decode(KeyKind::Sign431Secret, line.as_bytes()).expect("own line");
    wiped("key_line::RawKey", raw, 6);
    wiped("key_line::KeyLine", line, 8);
}
