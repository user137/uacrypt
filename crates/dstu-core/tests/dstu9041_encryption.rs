//! Black-box tests for `dstu_core::hazmat::dstu9041::encryption` (encrypt/decrypt composition,
//! clauses 11/12 - see `docs/pseudocode/dstu9041.md`). Test-first per T-177: written before
//! `encryption` exists. The three CLAUDE.md-mandated categories: correctness, rejection/tamper,
//! misuse/degenerate - plus the D-110/T-152-precedented explicit boundary cluster.

use dstu_core::hazmat::dstu9041::curve256::{base_point, order, Point};
use dstu_core::hazmat::dstu9041::encryption::{decrypt, encrypt, EncryptError};
use dstu_core::hazmat::dstu9041::fp256::FieldElement;
use dstu_core::hazmat::kalyna_kw::Kalyna256_256Kw;
use proptest::prelude::*;

fn decode_hex_padded(s: &str) -> [u8; 32] {
    let mut padded = String::with_capacity(64);
    for _ in 0..(64 - s.len()) {
        padded.push('0');
    }
    padded.push_str(s);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&padded[i * 2..i * 2 + 2], 16).expect("valid hex digit");
    }
    out
}

fn scalar(hex: &str) -> [u8; 32] {
    decode_hex_padded(hex)
}

fn decode_hex_vec(s: &str) -> Vec<u8> {
    let padded;
    let s = if s.len().is_multiple_of(2) {
        s
    } else {
        padded = format!("0{s}");
        &padded
    };
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex digit"))
        .collect()
}

fn extract<'a>(json: &'a str, key: &str) -> &'a str {
    let pattern = format!("\"{key}\": \"");
    let start = json.find(pattern.as_str()).expect("key present in vector");
    let after = &json[start + pattern.len()..];
    let end = after.find('"').expect("well-formed test-vector JSON");
    &after[..end]
}

fn point_from_block(json: &str, block_key: &str) -> Point {
    let pattern = format!("\"{block_key}\": {{");
    let start = json.find(pattern.as_str()).expect("block present");
    let block = &json[start..];
    let end = block.find('}').expect("well-formed block");
    let block = &block[..end];
    Point {
        x: FieldElement::from_be_bytes(&decode_hex_padded(extract(block, "x_hex"))),
        y: FieldElement::from_be_bytes(&decode_hex_padded(extract(block, "y_hex"))),
    }
}

const CURVE_VECTOR: &str = include_str!("vectors/dstu9041/curve-E256-1.json");
const EXAMPLE_VECTOR: &str = include_str!("vectors/dstu9041/g1-worked-example.json");

fn q_point() -> Point {
    point_from_block(EXAMPLE_VECTOR, "public_key_Q")
}

fn epsilon() -> [u8; 32] {
    scalar(extract(EXAMPLE_VECTOR, "ephemeral_key_epsilon_hex"))
}

fn private_key_e() -> [u8; 32] {
    scalar(extract(EXAMPLE_VECTOR, "private_key_e_hex"))
}

fn message() -> Vec<u8> {
    decode_hex_vec(extract(EXAMPLE_VECTOR, "message_M_hex"))
}

const MESSAGE_BITS: usize = 128;

fn ciphertext_c() -> [u8; 128] {
    let bytes = decode_hex_vec(extract(EXAMPLE_VECTOR, "ciphertext_C_hex"));
    bytes.try_into().expect("vector's C is 128 bytes")
}

// --- Correctness ---

#[test]
fn encrypt_matches_worked_example_ciphertext() {
    let c = encrypt(&message(), MESSAGE_BITS, q_point(), &epsilon()).expect("valid inputs");
    assert_eq!(c, ciphertext_c());
}

#[test]
fn decrypt_matches_worked_example_message() {
    let (m_tilde, bit_length) =
        decrypt(&ciphertext_c(), &private_key_e()).expect("vector's own ciphertext");
    assert_eq!(bit_length, MESSAGE_BITS);
    let message_bytes = bit_length.div_ceil(8);
    assert_eq!(
        &m_tilde[m_tilde.len() - message_bytes..],
        message().as_slice()
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    #[cfg_attr(miri, ignore = "each case runs 4 full 256-iteration scalar-multiply ladders (Q derivation, R, T, T') - too slow to interpret under Miri, see docs/TASKS.md T-100/T-177")]
    fn round_trip_encrypt_decrypt(
        message in proptest::collection::vec(any::<u8>(), 1..=25),
        epsilon_byte in 2u8..=250,
        e_byte in 2u8..=250,
    ) {
        let message_bits = message.len() * 8;
        let mut eps = [0u8; 32];
        eps[31] = epsilon_byte;
        let mut e = [0u8; 32];
        e[31] = e_byte;

        let q = base_point().scalar_multiply(&e);
        let c = encrypt(&message, message_bits, q, &eps).expect("within L_MAX_P by construction");
        let (m_tilde, recovered_bits) = decrypt(&c, &e).expect("self-encrypted ciphertext");
        prop_assert_eq!(recovered_bits, message_bits);
        let message_bytes = recovered_bits.div_ceil(8);
        prop_assert_eq!(&m_tilde[m_tilde.len() - message_bytes..], message.as_slice());
    }
}

// --- Rejection / tamper: every case must return Err, never panic ---

#[test]
fn tampered_r_is_rejected() {
    let mut c = ciphertext_c();
    c[0] ^= 0x01;
    assert!(decrypt(&c, &private_key_e()).is_err());
}

#[test]
fn tampered_t_is_rejected() {
    let mut c = ciphertext_c();
    c[100] ^= 0x01;
    assert!(decrypt(&c, &private_key_e()).is_err());
}

#[test]
fn tampered_kw_appended_zero_block_is_rejected() {
    // The KW ciphertext's tail block corresponds to the "M' || 0x00*32" appended block on the
    // input side - flipping a byte there must still be caught (via kalyna_kw's own checksum).
    let mut c = ciphertext_c();
    let last = c.len() - 1;
    c[last] ^= 0x01;
    assert!(decrypt(&c, &private_key_e()).is_err());
}

#[test]
fn wrong_private_key_is_rejected() {
    let mut wrong_e = private_key_e();
    wrong_e[31] ^= 0x02;
    assert!(decrypt(&ciphertext_c(), &wrong_e).is_err());
}

#[test]
fn wrong_public_key_is_rejected() {
    // encrypt() under a different Q must not decrypt correctly under the original e/Q pairing.
    let mut other_e = private_key_e();
    other_e[31] ^= 0x04;
    let other_q = base_point().scalar_multiply(&other_e);
    let c = encrypt(&message(), MESSAGE_BITS, other_q, &epsilon()).expect("valid inputs");
    assert!(decrypt(&c, &private_key_e()).is_err());
}

// --- Misuse / degenerate ---

#[test]
fn encrypt_rejects_zero_length_message() {
    assert!(encrypt(&[], 0, q_point(), &epsilon()).is_err());
}

#[test]
fn encrypt_rejects_message_over_l_max_p() {
    let over = [0u8; 26]; // 208 bits > 200
    assert!(encrypt(&over, 208, q_point(), &epsilon()).is_err());
}

#[test]
fn encrypt_rejects_epsilon_out_of_range() {
    assert!(encrypt(&message(), MESSAGE_BITS, q_point(), &[0u8; 32]).is_err());
    let mut one = [0u8; 32];
    one[31] = 1;
    assert!(encrypt(&message(), MESSAGE_BITS, q_point(), &one).is_err());
    let n = order();
    assert!(encrypt(&message(), MESSAGE_BITS, q_point(), &n).is_err());
}

// The boundary-value cluster (advisor-reviewed plan): r=0, r=1, r=p-1 (this session's own
// security fix), and r^2=a*d^-1 mod p must all reject identically via crafted ciphertext.
#[test]
fn crafted_ciphertext_r_zero_is_rejected() {
    let mut c = [0u8; 128];
    c[128 - 96..].copy_from_slice(&[0xAAu8; 96]); // r=0 (all-zero prefix), arbitrary t
    assert!(decrypt(&c, &private_key_e()).is_err());
}

#[test]
fn crafted_ciphertext_r_one_is_rejected() {
    let mut c = [0xAAu8; 128];
    c[..32].copy_from_slice(&[0u8; 32]);
    c[31] = 1;
    assert!(decrypt(&c, &private_key_e()).is_err());
}

#[test]
fn crafted_ciphertext_r_p_minus_one_is_rejected() {
    let p_hex = extract(CURVE_VECTOR, "p_hex");
    let mut c = [0xAAu8; 128];
    let p_minus_1 = FieldElement::from_be_bytes(&decode_hex_padded(p_hex)).sub(FieldElement::ONE);
    c[..32].copy_from_slice(&p_minus_1.to_be_bytes());
    assert!(decrypt(&c, &private_key_e()).is_err());
}

#[test]
fn crafted_ciphertext_r_squared_equals_a_over_d_is_rejected() {
    // r^2 = a/d mod p (the D_{1,2} singular-point exclusion, clause 12 step 2's own literal check).
    let a = {
        let mut b = [0u8; 32];
        b[31] = 2;
        FieldElement::from_be_bytes(&b)
    };
    let d = {
        let mut b = [0u8; 32];
        b[31] = 0x18;
        FieldElement::from_be_bytes(&b)
    };
    let a_over_d = a.multiply(d.invert());
    let r = a_over_d.sqrt();
    assert_eq!(
        r.square(),
        a_over_d,
        "sanity: a/d must actually be a residue for this curve"
    );
    let mut c = [0xAAu8; 128];
    c[..32].copy_from_slice(&r.to_be_bytes());
    assert!(decrypt(&c, &private_key_e()).is_err());
}

/// The same values of `r` with a `t` that opens. For such an `r` the wrapping key is the `x` of
/// `e * (r, y)`, which for `r = 1` and `r = p - 1` anyone can compute without `e`. With filler for `t`
/// the key wrap refuses anyway, and a missing check of `r` stays unseen (T-353).
#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
fn a_degenerate_r_is_rejected_even_when_t_is_genuine() {
    let small = |value: u16| {
        let mut b = [0u8; 32];
        b[30..].copy_from_slice(&value.to_be_bytes());
        FieldElement::from_be_bytes(&b)
    };
    let (a, d) = (small(2), small(0x18));
    let one = FieldElement::ONE;
    let e = private_key_e();
    let q = base_point().scalar_multiply(&e);
    let genuine = encrypt(&message(), MESSAGE_BITS, q, &epsilon()).expect("valid inputs");
    let kappa = q.scalar_multiply(&epsilon()).x.to_be_bytes();
    let mut wrapped = [0u8; 64];
    Kalyna256_256Kw::unwrap(&kappa, &genuine[32..], &mut wrapped)
        .expect("kappa is the wrapping key");

    let with_r = |x: FieldElement, y: FieldElement| {
        let kappa = Point { x, y }.scalar_multiply(&e).x.to_be_bytes();
        let mut c = genuine;
        c[..32].copy_from_slice(&x.to_be_bytes());
        Kalyna256_256Kw::wrap(&kappa, &wrapped, &mut c[32..]).expect("the lengths match");
        c
    };
    let r = FieldElement::from_be_bytes(genuine[..32].try_into().expect("r is 32 bytes"));
    let y = one
        .sub(r.square())
        .multiply(a.sub(d.multiply(r.square())).invert())
        .sqrt();
    assert!(
        decrypt(&with_r(r, y), &e).is_ok(),
        "control: a good r opens"
    );

    let zero = FieldElement::ZERO;
    for (name, x, y) in [
        ("0", zero, a.invert().sqrt()),
        ("1", one, zero),
        ("p-1", zero.sub(one), zero),
        ("sqrt(a/d)", a.multiply(d.invert()).sqrt(), zero),
    ] {
        assert!(decrypt(&with_r(x, y), &e).is_err(), "r = {name}");
    }
}

// --- Boundary conditions (message-length and epsilon-range positive boundaries) ---

#[test]
fn message_bits_at_exactly_l_max_p_round_trips() {
    let message = [0xAAu8; 25]; // exactly 200 bits, L_MAX_P
    let c =
        encrypt(&message, 200, q_point(), &epsilon()).expect("200 bits == L_MAX_P, must succeed");
    let (m_tilde, bit_length) = decrypt(&c, &private_key_e()).expect("valid ciphertext");
    assert_eq!(bit_length, 200);
    assert_eq!(m_tilde, message);
}

#[test]
fn message_bits_at_l_max_p_minus_one_round_trips() {
    // 199 bits: same 25-byte buffer as the 200-bit case, top bit of the first byte cleared.
    let mut message = [0xAAu8; 25];
    message[0] = 0x2A;
    let c = encrypt(&message, 199, q_point(), &epsilon()).expect("199 <= L_MAX_P");
    let (_m_tilde, bit_length) = decrypt(&c, &private_key_e()).expect("valid ciphertext");
    assert_eq!(bit_length, 199);

    message[0] = 0xAA;
    assert_eq!(
        encrypt(&message, 199, q_point(), &epsilon()).err(),
        Some(EncryptError::InvalidMessage),
        "bit 199 is outside a 199-bit message"
    );
}

#[test]
fn message_bits_at_one_round_trips() {
    let message = [0x01u8];
    let c = encrypt(&message, 1, q_point(), &epsilon()).expect("1 bit is the minimum valid length");
    let (m_tilde, bit_length) = decrypt(&c, &private_key_e()).expect("valid ciphertext");
    assert_eq!(bit_length, 1);
    assert_eq!(*m_tilde.last().expect("non-empty"), 0x01);
}

#[test]
fn epsilon_at_minimum_valid_value_round_trips() {
    let mut eps = [0u8; 32];
    eps[31] = 2; // minimum valid scalar (is_valid_scalar's own boundary)
    let c = encrypt(&message(), MESSAGE_BITS, q_point(), &eps).expect("epsilon=2 is valid");
    assert!(decrypt(&c, &private_key_e()).is_ok());
}

#[test]
fn epsilon_at_maximum_valid_value_round_trips() {
    let mut eps = order();
    eps[31] -= 2; // n-2, the maximum valid scalar
    let c = encrypt(&message(), MESSAGE_BITS, q_point(), &eps).expect("epsilon=n-2 is valid");
    assert!(decrypt(&c, &private_key_e()).is_ok());
}

// T-307: `encrypt` takes a caller-built `Point` (public fields). A recipient point of small order
// or off the curve makes `T = eps*Q` - and so the KW key - computable without any secret; such a
// `Q` is refused before anything is wrapped.
#[test]
fn t307_degenerate_recipient_point_is_rejected() {
    let p_minus_1 = FieldElement::ZERO.sub(FieldElement::ONE);
    let order_two = Point {
        x: p_minus_1,
        y: FieldElement::ZERO,
    };
    let off_curve = Point {
        x: FieldElement::ZERO,
        y: FieldElement::ZERO,
    };
    for q in [Point::NEUTRAL, order_two, off_curve] {
        assert_eq!(
            encrypt(&message(), MESSAGE_BITS, q, &epsilon()),
            Err(EncryptError::InvalidPublicKey)
        );
    }
}

fn even_private_key() -> [u8; 32] {
    scalar("2a")
}

/// Replacing `r` by `p - r` moves `R` to `R + (p-1, 0)`, outside the prime-order subgroup. Under an
/// even private key that term vanishes, `kappa` does not change, and everything after `r` is
/// genuine: only the subgroup check in `decrypt` stops a second ciphertext for the same message
/// that also reveals the private key's lowest bit (T-344).
#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
fn negated_r_is_rejected_under_an_even_private_key() {
    let e = even_private_key();
    let q = base_point().scalar_multiply(&e);
    let mut c = encrypt(&message(), MESSAGE_BITS, q, &epsilon()).expect("valid inputs");
    decrypt(&c, &e).expect("the genuine ciphertext opens");
    let r = FieldElement::from_be_bytes(c[..32].try_into().expect("r is 32 bytes"));
    c[..32].copy_from_slice(&FieldElement::ZERO.sub(r).to_be_bytes());
    assert!(decrypt(&c, &e).is_err());
}

/// A sender knows `kappa`, so it can wrap anything: a block after `M'` that is not all zero is
/// refused although the key-wrap check value and the message hash are right.
#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
fn a_nonzero_block_after_the_message_is_rejected() {
    let q = base_point().scalar_multiply(&private_key_e());
    let mut c = encrypt(&message(), MESSAGE_BITS, q, &epsilon()).expect("valid inputs");
    let kappa = q.scalar_multiply(&epsilon()).x.to_be_bytes();
    let mut wrapped = [0u8; 64];
    Kalyna256_256Kw::unwrap(&kappa, &c[32..], &mut wrapped).expect("kappa is the wrapping key");
    let mut rewrap = |block: &[u8; 64]| {
        Kalyna256_256Kw::wrap(&kappa, block, &mut c[32..]).expect("the lengths match");
        decrypt(&c, &private_key_e())
    };
    assert!(rewrap(&wrapped).is_ok());
    wrapped[63] = 1;
    assert!(rewrap(&wrapped).is_err());
}

/// Clause 12 step 10: a hash identifier outside the ones in use is refused. The hash does not
/// cover it, so nothing else in `M'` tells the two apart (T-352).
#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
fn an_unknown_hash_identifier_is_rejected() {
    let q = base_point().scalar_multiply(&private_key_e());
    let mut c = encrypt(&message(), MESSAGE_BITS, q, &epsilon()).expect("valid inputs");
    let kappa = q.scalar_multiply(&epsilon()).x.to_be_bytes();
    let mut wrapped = [0u8; 64];
    Kalyna256_256Kw::unwrap(&kappa, &c[32..], &mut wrapped).expect("kappa is the wrapping key");
    assert_eq!(wrapped[0], 0x01, "Kupyna");
    for id in [0x00, 0x02, 0x7F, 0x81] {
        wrapped[0] = id;
        Kalyna256_256Kw::wrap(&kappa, &wrapped, &mut c[32..]).expect("the lengths match");
        assert!(decrypt(&c, &private_key_e()).is_err(), "i_H = {id:#04x}");
    }
}
