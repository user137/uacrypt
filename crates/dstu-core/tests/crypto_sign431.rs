//! Tests for `dstu_core::crypto_sign431` - the `m=431` sibling of `crypto_sign431`
//! (`docs/TASKS.md` T-338, `docs/DECISIONS.md` D-280), derived from `tests/crypto_sign431.rs` and
//! keeping its coverage: deterministic nonce, digest API, key round trips, generator range,
//! malformed and small-subgroup verifying keys, non-canonical coordinates. The curve math itself
//! is checked against Bouncy Castle in `tests/dstu4145_m431.rs`.

use dstu_core::crypto_sign431::{Signature, SigningKey, VerifyingKey};
use dstu_core::hazmat::dstu4145::curve431::{order, Point};
use dstu_core::hazmat::dstu4145::gf2m431::FieldElement;
use dstu_core::hazmat::dstu4145::scalar431::Scalar;
use dstu_core::hazmat::dstu4145::signature431;
use dstu_core::hazmat::kupyna::{Kupyna384, Kupyna384Hasher};
use dstu_core::hazmat::kupyna_kmac::Kupyna512Kmac;
use proptest::prelude::*;

/// A small, obviously-below-`n` test scalar, distinguished only by its low byte.
fn small_scalar(low_byte: u8) -> [u8; 54] {
    let mut out = [0u8; 54];
    out[53] = low_byte;
    out
}

// Every #[test] below (except the two from_bytes rejection tests, which never derive a public
// key) runs `Point::scalar_multiply`'s 431-iteration constant-time ladder at least once (even
// slower under Miri than `m=163`'s 163-iteration ladder - same posture as `tests/crypto_sign.rs`,
// docs/TASKS.md T-100/T-85/D-46). Excluded from CI's required Miri gate only.

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn sign_is_deterministic() {
    let signing_key = SigningKey::from_bytes(&small_scalar(0x11)).expect("nonzero, below n");
    let sig_a = signing_key
        .sign(b"hello dstu4145 m=431")
        .expect("non-empty message");
    let sig_b = signing_key
        .sign(b"hello dstu4145 m=431")
        .expect("non-empty message");
    assert_eq!(sig_a.to_bytes(), sig_b.to_bytes());
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn sign_verify_roundtrip() {
    let signing_key = SigningKey::from_bytes(&small_scalar(0x2A)).expect("nonzero, below n");
    let verifying_key = signing_key.verifying_key();
    let sig = signing_key
        .sign(b"a real message")
        .expect("non-empty message");
    assert!(verifying_key.verify(b"a real message", &sig));
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn tampered_message_is_rejected() {
    let signing_key = SigningKey::from_bytes(&small_scalar(0x2A)).expect("nonzero, below n");
    let verifying_key = signing_key.verifying_key();
    let sig = signing_key
        .sign(b"a real message")
        .expect("non-empty message");
    assert!(!verifying_key.verify(b"a different message", &sig));
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn tampered_signature_is_rejected() {
    let signing_key = SigningKey::from_bytes(&small_scalar(0x2A)).expect("nonzero, below n");
    let verifying_key = signing_key.verifying_key();
    let mut sig = signing_key
        .sign(b"a real message")
        .expect("non-empty message")
        .to_bytes();
    sig[107] ^= 1; // flip the low bit of r (bytes 54..108)
    let sig = dstu_core::crypto_sign431::Signature::from_bytes(&sig);
    assert!(!verifying_key.verify(b"a real message", &sig));
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn wrong_verifying_key_is_rejected() {
    let signing_key_a = SigningKey::from_bytes(&small_scalar(0x2A)).expect("nonzero, below n");
    let signing_key_b = SigningKey::from_bytes(&small_scalar(0x2B)).expect("nonzero, below n");
    let sig = signing_key_a
        .sign(b"a real message")
        .expect("non-empty message");
    assert!(!signing_key_b
        .verifying_key()
        .verify(b"a real message", &sig));
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn sign_digest_matches_sign_on_the_same_message() {
    let signing_key = SigningKey::from_bytes(&small_scalar(0x2A)).expect("nonzero, below n");
    let digest = Kupyna384::digest(b"a real message");
    assert_eq!(
        signing_key
            .sign(b"a real message")
            .expect("non-empty message")
            .to_bytes(),
        signing_key.sign_digest(&digest).to_bytes(),
        "sign() must be equivalent to hashing then sign_digest()"
    );
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn sign_digest_verify_digest_roundtrip_with_streamed_hash() {
    let signing_key = SigningKey::from_bytes(&small_scalar(0x2A)).expect("nonzero, below n");
    let verifying_key = signing_key.verifying_key();

    let mut hasher = Kupyna384Hasher::new();
    hasher.update(b"a real ");
    hasher.update(b"message");
    let digest = hasher.finalize();

    assert_eq!(digest, Kupyna384::digest(b"a real message"));

    let sig = signing_key.sign_digest(&digest);
    assert!(verifying_key.verify_digest(&digest, &sig));
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn verify_digest_rejects_tampered_digest() {
    let signing_key = SigningKey::from_bytes(&small_scalar(0x2A)).expect("nonzero, below n");
    let verifying_key = signing_key.verifying_key();
    let digest = Kupyna384::digest(b"a real message");
    let sig = signing_key.sign_digest(&digest);

    let mut wrong_digest = digest;
    wrong_digest[47] ^= 1;
    assert!(!verifying_key.verify_digest(&wrong_digest, &sig));
}

// T-122-equivalent: `SigningKey::generate()` draws `d` from the OS CSPRNG via rejection sampling.
// Run several times, not once.
#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn generate_produces_a_key_that_signs_and_verifies() {
    for _ in 0..20 {
        let signing_key = SigningKey::generate().expect("OS CSPRNG available in test environment");
        let verifying_key = signing_key.verifying_key();
        let sig = signing_key
            .sign(b"a freshly generated key can sign")
            .expect("non-empty message");
        assert!(verifying_key.verify(b"a freshly generated key can sign", &sig));
    }
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn to_bytes_round_trips_through_from_bytes() {
    let original = SigningKey::generate().expect("OS CSPRNG available in test environment");
    let bytes = original.to_bytes();
    let restored = SigningKey::from_bytes(&bytes).expect("generate() always produces a valid d");
    assert_eq!(
        original.verifying_key().to_uncompressed_bytes(),
        restored.verifying_key().to_uncompressed_bytes()
    );
    let sig = restored
        .sign(b"round-tripped key can still sign")
        .expect("non-empty message");
    assert!(original
        .verifying_key()
        .verify(b"round-tripped key can still sign", &sig));
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn two_calls_to_generate_produce_different_keys() {
    let a = SigningKey::generate().expect("OS CSPRNG available in test environment");
    let b = SigningKey::generate().expect("OS CSPRNG available in test environment");
    assert_ne!(
        a.verifying_key().to_uncompressed_bytes(),
        b.verifying_key().to_uncompressed_bytes()
    );
}

// T-239: `n` is just below 2^430, so a uniform `d` in [1, n-1] lies at or above 2^424 (byte 0 >=
// 0x01) with probability ~63/64. Needing only 48 of 64 keeps a false failure far below 2^-40.
#[test]
fn generate_covers_the_full_range_below_n() {
    let high = (0..64)
        .filter(|_| {
            let d = SigningKey::generate()
                .expect("OS CSPRNG available in test environment")
                .to_bytes();
            d[0] >= 0x01
        })
        .count();
    assert!(high >= 48, "only {high} of 64 keys reached d >= 2^424");
}

#[test]
fn from_bytes_rejects_zero_scalar() {
    assert!(SigningKey::from_bytes(&[0u8; 54]).is_none());
}

#[test]
fn from_bytes_rejects_scalar_at_or_above_order() {
    let n = dstu_core::hazmat::dstu4145::curve431::order();
    assert!(SigningKey::from_bytes(&n).is_none());
}

proptest! {
    #[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
    #[test]
    fn dstu4145_crypto_sign431_roundtrip(
        d_bytes in prop::collection::vec(any::<u8>(), 53),
        message in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let mut d_arr = [0u8; 54];
        d_arr[1..].copy_from_slice(&d_bytes);
        prop_assume!(d_arr != [0u8; 54]);

        let signing_key = match SigningKey::from_bytes(&d_arr) {
            Some(k) => k,
            None => return Ok(()), // d < 2^424 < n always; kept for symmetry
        };
        let verifying_key = signing_key.verifying_key();
        let sig = signing_key.sign(&message).expect("non-empty message");
        prop_assert!(verifying_key.verify(&message, &sig));
    }
}

// T-278: the malicious-key rejections of `tests/dstu4145_m431.rs`, through the public
// `VerifyingKey::from_uncompressed_bytes` decoding path. `Infinity` has no 108-byte encoding here;
// the all-zero encoding decodes to the off-curve `(0, 0)` instead.

fn curve431_order_two_point() -> (FieldElement, FieldElement) {
    let json = include_str!("vectors/dstu4145/gf2m431_arith.json");
    let pattern = "\"b\": \"";
    let start = json.find(pattern).expect("curve b in test vector JSON") + pattern.len();
    let hex = &json[start..start + json[start..].find('"').expect("well-formed JSON")];
    let mut b_bytes = [0u8; 54];
    let digits = hex.len() / 2;
    for i in 0..digits {
        b_bytes[54 - digits + i] =
            u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("valid hex digit");
    }
    let b = FieldElement::from_be_bytes(&b_bytes);
    let mut y = b;
    for _ in 0..430 {
        y = y.square();
    }
    assert_eq!(y.square(), b, "test setup: y must satisfy y^2 = b");
    (FieldElement::ZERO, y)
}

fn encode_point(x: FieldElement, y: FieldElement) -> [u8; 108] {
    let mut out = [0u8; 108];
    out[..54].copy_from_slice(&x.to_be_bytes());
    out[54..].copy_from_slice(&y.to_be_bytes());
    out
}

/// A forgery for any key `Q` with `r*Q == Infinity` for even `r`: `s*G + r*Q == s*G`, so
/// `r = truncate(h * (s*G).x)` satisfies the verify equation unless `Q` is validated first.
fn forge_even_r(digest: &[u8; 48]) -> Signature {
    let h = signature431::hash_to_field(digest);
    (1..200u8)
        .find_map(|k| {
            let mut s = [0u8; 54];
            s[53] = k;
            s[30] = k.wrapping_mul(29);
            let Point::Affine(x, _) = Point::generator().scalar_multiply(&s) else {
                return None;
            };
            let mut r = h.multiply(x).to_be_bytes();
            r[0] &= 0x1F;
            (r != [0u8; 54] && r[53] & 1 == 0).then(|| {
                let mut bytes = [0u8; 108];
                bytes[..54].copy_from_slice(&s);
                bytes[54..].copy_from_slice(&r);
                Signature::from_bytes(&bytes)
            })
        })
        .expect("about half of all candidates give a nonzero even r")
}

/// The unvalidated verify equation: `r == truncate(h * (s*G + r*Q).x)`.
fn passes_verify_equation(digest: &[u8; 48], sig: &Signature, q: Point) -> bool {
    let bytes = sig.to_bytes();
    let s: [u8; 54] = bytes[..54].try_into().unwrap();
    let r: [u8; 54] = bytes[54..].try_into().unwrap();
    let h = signature431::hash_to_field(digest);
    match Point::generator().scalar_multiply(&s) + q.scalar_multiply(&r) {
        Point::Affine(x, _) => {
            let mut candidate = h.multiply(x).to_be_bytes();
            candidate[0] &= 0x1F;
            candidate == r
        }
        Point::Infinity => false,
    }
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn malformed_verifying_keys_are_rejected() {
    let digest = [0x55u8; 48];
    let sig = forge_even_r(&digest);
    let (zero, t2_y) = curve431_order_two_point();
    for (name, bytes) in [
        ("all-zero", [0u8; 108]),
        ("off-curve (0, 1)", encode_point(zero, FieldElement::ONE)),
        ("order-2 (0, sqrt(b))", encode_point(zero, t2_y)),
    ] {
        let q = Point::Affine(
            FieldElement::from_be_bytes(&bytes[..54]),
            FieldElement::from_be_bytes(&bytes[54..]),
        );
        assert!(
            passes_verify_equation(&digest, &sig, q),
            "test setup: the forgery must satisfy the unvalidated verify equation under {name}"
        );
        let key = VerifyingKey::from_uncompressed_bytes(&bytes);
        assert!(!key.verify_digest(&digest, &sig), "{name}");
    }
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn order_2n_verifying_key_is_rejected() {
    let signing_key = SigningKey::from_bytes(&small_scalar(0x2A)).expect("nonzero, below n");
    let genuine = signing_key.verifying_key();
    let q_bytes = genuine.to_uncompressed_bytes();
    let q = Point::Affine(
        FieldElement::from_be_bytes(&q_bytes[..54]),
        FieldElement::from_be_bytes(&q_bytes[54..]),
    );
    let (t2_x, t2_y) = curve431_order_two_point();
    let Point::Affine(x, y) = q + Point::Affine(t2_x, t2_y) else {
        panic!("Q + T2 is never Infinity: Q has odd order n");
    };
    let substituted = VerifyingKey::from_uncompressed_bytes(&encode_point(x, y));

    // An even r means r*T2 == O, so this genuine signature also satisfies the equation under Q + T2.
    let (message, sig) = (0u8..=255)
        .map(|i| {
            let message = [b'm', i];
            let sig = signing_key.sign(&message).expect("non-empty message");
            (message, sig)
        })
        .find(|(_, sig)| sig.to_bytes()[107] & 1 == 0)
        .expect("about half of all signatures have an even r");
    assert!(
        genuine.verify(&message, &sig),
        "the genuine key must still verify"
    );
    assert!(
        !substituted.verify(&message, &sig),
        "a verifying key of order 2n must be rejected"
    );
}

#[cfg_attr(
    miri,
    ignore = "Point::scalar_multiply's 431-iteration ladder is too slow to interpret under Miri - see docs/TASKS.md T-100"
)]
#[test]
fn t299_non_canonical_verifying_key_is_rejected() {
    let signing_key = SigningKey::from_bytes(&small_scalar(0x2A)).expect("nonzero, below n");
    let pk = signing_key.verifying_key().to_uncompressed_bytes();
    let sig = signing_key
        .sign(b"a real message")
        .expect("non-empty message");
    assert!(VerifyingKey::from_uncompressed_bytes(&pk).verify(b"a real message", &sig));
    // T-299: a coordinate >= 2^431 (here `x + f` or `y + f`, f = z^431 + z^5 + z^3 + z + 1) is
    // not a field element - see the m=163 test of the same name in `tests/crypto_sign.rs`.
    for (hi, lo) in [(0usize, 53usize), (54, 107)] {
        let mut bad = pk;
        bad[hi] ^= 0x80;
        bad[lo] ^= 0x2B;
        let key = VerifyingKey::from_uncompressed_bytes(&bad);
        assert!(
            !key.verify(b"a real message", &sig),
            "coordinate at byte {hi} + f accepted"
        );
    }
}

/// `bytes` as a big-endian integer mod `n`, by Horner's rule over the public scalar arithmetic -
/// not the reduction `derive_nonce` itself uses.
fn wide_mod_n(bytes: &[u8]) -> Scalar {
    let base = Scalar::from_be_bytes(&[1, 0]);
    bytes
        .iter()
        .fold(Scalar::from_be_bytes(&[0]), |acc, &byte| {
            &acc.multiply(&base) + &Scalar::from_be_bytes(&[byte])
        })
}

/// The nonce is `Kupyna512Kmac(d, digest || counter) mod n` (D-46). A nonce that ignored the message
/// would still sign and verify, and be deterministic, while two signatures revealed the key (T-344).
#[cfg_attr(miri, ignore = "slow ladder under Miri - see docs/TASKS.md T-100")]
#[test]
fn nonce_is_derived_from_the_key_and_the_message() {
    let d = small_scalar(0x2A);
    let signing_key = SigningKey::from_bytes(&d).expect("nonzero, below n");
    let mut mac_key = [0u8; 64];
    mac_key[10..].copy_from_slice(&d);
    let mut r_halves = Vec::new();
    for message in [&b"first message"[..], b"second message"] {
        let digest = Kupyna384::digest(message);
        let mut mac_input = digest.to_vec();
        mac_input.push(0);
        let mac = Kupyna512Kmac::mac(&mac_key, &mac_input).expect("key has the required length");
        let (r, s) = signature431::sign(
            &digest,
            &Scalar::from_be_bytes(&d),
            &wide_mod_n(&mac),
            Point::generator(),
        )
        .expect("not a degenerate nonce");
        assert_eq!(
            signing_key
                .sign(message)
                .expect("non-empty message")
                .to_bytes()[..],
            [s, r].concat()
        );
        r_halves.push(r);
    }
    assert_ne!(
        r_halves[0], r_halves[1],
        "two messages must not share a nonce"
    );
}

/// `s + n` names the same scalar as `s`, so only the range check stops a second valid signature
/// for the same message (T-344).
#[cfg_attr(miri, ignore = "slow ladder under Miri - see docs/TASKS.md T-100")]
#[test]
fn verify_rejects_s_plus_the_group_order() {
    let d = small_scalar(0x2A);
    let signing_key = SigningKey::from_bytes(&d).expect("nonzero, below n");
    let Point::Affine(x, y) = Point::generator().scalar_multiply(&d) else {
        panic!("d*G is not the point at infinity");
    };
    let q = Point::Affine(x, x + y); // Q = -d*G
    let message = b"malleability";
    let digest = Kupyna384::digest(message);
    let sig = signing_key
        .sign(message)
        .expect("non-empty message")
        .to_bytes();
    let mut r = [0u8; 54];
    let mut s = [0u8; 54];
    s.copy_from_slice(&sig[..54]);
    r.copy_from_slice(&sig[54..]);
    assert!(signature431::verify(&digest, &r, &s, q, Point::generator()));

    let mut carry = 0u16;
    for (byte, order) in s.iter_mut().zip(order()).rev() {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "s + n must still fit the encoding");
    assert!(!signature431::verify(
        &digest,
        &r,
        &s,
        q,
        Point::generator()
    ));
}
