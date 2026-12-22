//! Black-box tests for `dstu_core::hazmat::dstu9041::message512` (T-192 Phase 3 - see
//! `docs/pseudocode/dstu9041.md` "Message formatting", Table 1's `l(p)=512` row). Test-first per
//! T-192's own plan: written before `message512` exists.
//!
//! No Додаток Г.3 worked example is transcribed yet (that's T-192 Phase 4) - unlike
//! `dstu9041_message.rs`, this file has no vector-matching tests for `build_m_prime`/
//! `kw_plaintext_from_m_prime`/`parse_m_prime`'s exact output against a real worked example; it
//! checks internal self-consistency (round-trip, boundary lengths) instead. See
//! `message512.rs`'s own doc comment for why `kw_plaintext_from_m_prime`'s shape is provisional
//! until Phase 4 confirms it against Додаток Г.3, same posture this project uses elsewhere for an
//! empirical-but-unconfirmed primitive (D-15/D-41's pattern).

use dstu_core::hazmat::dstu9041::message512::{
    build_m_prime, encode_l_m_tilde, format_m_tilde, kw_plaintext_from_m_prime, parse_m_prime,
    MessageError, L_MAX_P,
};
use proptest::prelude::*;

#[test]
fn format_m_tilde_rejects_message_over_l_max_p() {
    let message = [0u8; 54]; // 432 bits > L_MAX_P (424 bits)
    assert!(format_m_tilde(&message, L_MAX_P + 8).is_err());
}

#[test]
fn format_m_tilde_accepts_message_at_exactly_l_max_p() {
    let message = [0xAAu8; 53]; // exactly 424 bits
    assert!(format_m_tilde(&message, L_MAX_P).is_ok());
}

#[test]
fn format_m_tilde_rejects_zero_length_message() {
    let message = [0u8; 1];
    assert!(format_m_tilde(&message, 0).is_err());
}

#[test]
fn format_m_tilde_rejects_length_mismatch() {
    let message = [0u8; 2];
    assert!(format_m_tilde(&message, 8).is_err()); // message_bits says 1 byte, slice has 2
}

#[test]
fn kw_plaintext_appends_exactly_one_zero_block() {
    // Structural check, not a vector match (none exists yet, see this file's own doc comment):
    // M' is 64 bytes (one Kalyna-512 block); the provisional convention appends one more
    // all-zero 64-byte block, mirroring l(p)=256's own confirmed "M' || 0x00*32" shape at this
    // field width.
    let message = [0x11u8; 53];
    let m_tilde = format_m_tilde(&message, L_MAX_P).unwrap();
    let l_m_tilde = encode_l_m_tilde(L_MAX_P);
    let m_prime = build_m_prime(0x01, &m_tilde, &l_m_tilde);

    let kw_plaintext = kw_plaintext_from_m_prime(&m_prime);
    assert_eq!(kw_plaintext.len(), 128);
    assert_eq!(&kw_plaintext[..64], &m_prime);
    assert_eq!(&kw_plaintext[64..], &[0u8; 64]);
}

#[test]
fn parse_m_prime_round_trips_a_hand_built_m_prime() {
    let message = [0x42u8; 53];
    let m_tilde = format_m_tilde(&message, L_MAX_P).unwrap();
    let l_m_tilde = encode_l_m_tilde(L_MAX_P);
    let m_prime = build_m_prime(0x01, &m_tilde, &l_m_tilde);

    let parsed = parse_m_prime(&m_prime).expect("self-built M' must always parse");
    assert_eq!(parsed.hash_id, 0x01);
    assert_eq!(parsed.bit_length, L_MAX_P);
    assert_eq!(parsed.m_tilde, m_tilde);
}

#[test]
fn parse_m_prime_rejects_tampered_hash() {
    let message = [0x77u8; 53];
    let m_tilde = format_m_tilde(&message, L_MAX_P).unwrap();
    let l_m_tilde = encode_l_m_tilde(L_MAX_P);
    let mut m_prime = build_m_prime(0x01, &m_tilde, &l_m_tilde);
    m_prime[1] ^= 0xFF; // flip a byte inside the embedded hash field
    assert_eq!(
        parse_m_prime(&m_prime).err(),
        Some(MessageError::HashMismatch)
    );
}

/// The hash is computed over the bad value, as a sender would, so only the check named here can
/// refuse it (T-344).
#[test]
fn parse_m_prime_rejects_nonzero_padding() {
    let mut m_tilde = format_m_tilde(&[0xFFu8; 10], 80).expect("in range");
    for position in [0, 42] {
        m_tilde[position] = 0x01;
        let m_prime = build_m_prime(0x01, &m_tilde, &encode_l_m_tilde(80));
        assert_eq!(
            parse_m_prime(&m_prime).err(),
            Some(MessageError::PaddingNotZero)
        );
        m_tilde[position] = 0;
    }
}

/// Clause 12 step 17 speaks of bits, not bytes: `u` from `l_max(p) - 1` down to `l(M)` are zero.
/// Every length, with all of its own bits set and then with the first bit above them set too. The
/// hash is right in both, so only this check can refuse the second (T-352).
#[test]
fn every_bit_above_the_message_length_must_be_zero() {
    // A few lengths of each remainder modulo 8 are enough for Miri.
    for bits in (1..=L_MAX_P).step_by(if cfg!(miri) { 23 } else { 1 }) {
        let bytes = bits.div_ceil(8);
        let mut message = vec![0xFFu8; bytes];
        message[0] >>= 8 * bytes - bits;
        let mut m_tilde = format_m_tilde(&message, bits).expect("no bit above the length");
        let m_prime = build_m_prime(0x01, &m_tilde, &encode_l_m_tilde(bits));
        let parsed = parse_m_prime(&m_prime).expect("a full message of this length");
        assert_eq!((parsed.bit_length, parsed.m_tilde), (bits, m_tilde));

        if bits == L_MAX_P {
            continue;
        }
        let last = m_tilde.len() - 1;
        m_tilde[last - bits / 8] |= 1 << (bits % 8);
        let m_prime = build_m_prime(0x01, &m_tilde, &encode_l_m_tilde(bits));
        assert_eq!(
            parse_m_prime(&m_prime).err(),
            Some(MessageError::PaddingNotZero),
            "bit {bits} set in a message of {bits} bits"
        );
        if !bits.is_multiple_of(8) {
            message[0] |= 1 << (bits % 8);
            assert_eq!(
                format_m_tilde(&message, bits).err(),
                Some(MessageError::LengthMismatch),
                "{bits} bits"
            );
        }
    }
}

#[test]
fn parse_m_prime_rejects_a_bad_length() {
    let m_tilde = format_m_tilde(&[0x01u8; 53], L_MAX_P).expect("in range");
    for (bits, expected) in [
        (0, MessageError::ZeroLength),
        (L_MAX_P + 1, MessageError::MessageTooLong),
        (0xFFFF, MessageError::MessageTooLong),
    ] {
        let m_prime = build_m_prime(0x01, &m_tilde, &encode_l_m_tilde(bits));
        assert_eq!(parse_m_prime(&m_prime).err(), Some(expected), "{bits} bits");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn parse_m_prime_round_trips_build_m_prime(
        hash_id in any::<u8>(),
        message in proptest::collection::vec(any::<u8>(), 1..=53),
    ) {
        let message_bits = message.len() * 8;
        let m_tilde = format_m_tilde(&message, message_bits).expect("within L_MAX_P by construction");
        let l_m_tilde = encode_l_m_tilde(message_bits);
        let m_prime = build_m_prime(hash_id, &m_tilde, &l_m_tilde);

        let parsed = parse_m_prime(&m_prime).expect("self-built M' must always parse");
        prop_assert_eq!(parsed.hash_id, hash_id);
        prop_assert_eq!(parsed.bit_length, message_bits);
        prop_assert_eq!(parsed.m_tilde, m_tilde);
    }
}
