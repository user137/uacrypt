//! Black-box tests for `dstu_core::hazmat::dstu4145::{gf2m431, curve431, scalar431, signature431}`
//! (`docs/TASKS.md` T-338, `docs/DECISIONS.md` D-280) against
//! `tests/vectors/dstu4145/gf2m431_arith.json`: field, point and signature cases generated through
//! Bouncy Castle, plus BC's own `DSTU4145Test.test431()` known answer. Same hand-rolled JSON
//! reading as `dstu4145_gf2m257.rs`.

use dstu_core::hazmat::dstu4145::curve431::{self, Point};
use dstu_core::hazmat::dstu4145::gf2m431::FieldElement;
use dstu_core::hazmat::dstu4145::scalar431::Scalar;
use dstu_core::hazmat::dstu4145::signature431;

const JSON: &str = include_str!("vectors/dstu4145/gf2m431_arith.json");

fn decode_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex digit"))
        .collect()
}

/// Left-pads a big-endian hex value to the 54-byte width of every `m=431` encoding.
fn be54(s: &str) -> [u8; 54] {
    let bytes = decode_hex(s);
    let mut out = [0u8; 54];
    out[54 - bytes.len()..].copy_from_slice(&bytes);
    out
}

fn field(s: &str) -> FieldElement {
    FieldElement::from_be_bytes(&be54(s))
}

fn value<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("\"{key}\": \"");
    let start = obj.find(&pattern)? + pattern.len();
    let end = obj[start..].find('"').expect("well-formed JSON");
    Some(&obj[start..start + end])
}

fn get<'a>(obj: &'a str, key: &str) -> &'a str {
    value(obj, key).unwrap_or_else(|| panic!("missing {key}"))
}

/// One JSON-object substring per element of the named array.
fn objects<'a>(array_key: &str) -> Vec<&'a str> {
    let key_pos = JSON
        .find(&format!("\"{array_key}\""))
        .unwrap_or_else(|| panic!("missing {array_key}"));
    let start = JSON[key_pos..].find('[').expect("array") + key_pos;
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut object_start = 0usize;
    for (i, c) in JSON[start..].char_indices() {
        let pos = start + i;
        match c {
            '{' => {
                if depth == 0 {
                    object_start = pos;
                }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    out.push(&JSON[object_start..=pos]);
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }
    out
}

fn kat() -> &'static str {
    let start = JSON.find("\"kat\"").expect("kat object");
    let open = JSON[start..].find('{').expect("kat {") + start;
    let close = JSON[open..].find('}').expect("kat }") + open;
    &JSON[open..=close]
}

fn point(x: &str, y: &str) -> Point {
    Point::Affine(field(x), field(y))
}

#[test]
fn field_arithmetic_matches_bouncy_castle() {
    let cases = objects("field_cases");
    assert_eq!(cases.len(), 80);
    for case in cases {
        let op = get(case, "op");
        let a = field(get(case, "a"));
        let want = field(get(case, "result"));
        let got = match op {
            "add" => a + field(get(case, "b")),
            "multiply" => a.multiply(field(get(case, "b"))),
            "square" => a.square(),
            "invert" => a.invert(),
            other => panic!("unknown op {other}"),
        };
        assert_eq!(got, want, "{op} {}", get(case, "a"));
    }
}

#[test]
fn field_encoding_round_trips() {
    for case in objects("field_cases") {
        let bytes = be54(get(case, "a"));
        assert_eq!(FieldElement::from_be_bytes(&bytes).to_be_bytes(), bytes);
    }
}

#[test]
fn is_canonical_is_false_from_bit_431_up() {
    let mut bytes = [0u8; 54];
    bytes[0] = 0x7F;
    assert!(FieldElement::from_be_bytes(&bytes).is_canonical());
    bytes[0] = 0x80;
    assert!(!FieldElement::from_be_bytes(&bytes).is_canonical());
}

#[test]
fn domain_parameters_match_the_vectors_and_the_standard() {
    let n = be54(get(JSON, "order_n"));
    assert_eq!(curve431::order(), n);
    let base = JSON.find("\"base_point\"").expect("base_point");
    let g = point(get(&JSON[base..], "x"), get(&JSON[base..], "y"));
    assert_eq!(Point::generator(), g);
    assert!(Point::generator().is_on_curve());
}

/// The standard prints no base point, so the one taken from Bouncy Castle is checked against a
/// second, independent source: cryptonite's `DSTU4145_PARAMS_M431_PB` (little-endian bytes).
#[test]
fn base_point_matches_cryptonite() {
    let x_le = decode_hex(
        "7d857c94c5433bfd991e17c22684065850a9a249ed7bc249ae5a4e878689f872ef7ad524082ec3038e9aede7ba6ba13381d979ba621a",
    );
    let y_le = decode_hex(
        "b92de090e0243772e2b50833a54ba11e9b76c155a839188d6b39aa31f341a28df4a54c4b7551f466debd96febe0bf7c13140e1e1b570",
    );
    let to_be = |le: &[u8]| {
        let mut be = [0u8; 54];
        for (i, b) in le.iter().enumerate() {
            be[53 - i] = *b;
        }
        FieldElement::from_be_bytes(&be)
    };
    assert_eq!(
        Point::generator(),
        Point::Affine(to_be(&x_le), to_be(&y_le))
    );
}

#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
fn generator_has_order_n() {
    let g = Point::generator();
    assert_eq!(g.scalar_multiply(&curve431::order()), Point::Infinity);
    assert_ne!(g.double(), Point::Infinity);
    let mut n_minus_1 = curve431::order();
    n_minus_1[53] -= 1;
    assert_eq!(g.scalar_multiply(&n_minus_1), g.negate());
    let mut one = [0u8; 54];
    one[53] = 1;
    assert_eq!(g.scalar_multiply(&one), g);
    assert_eq!(g.scalar_multiply(&[0u8; 54]), Point::Infinity);
}

#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
fn point_arithmetic_matches_bouncy_castle() {
    let cases = objects("point_cases");
    assert_eq!(cases.len(), 60);
    for case in cases {
        let r = point(get(case, "rx"), get(case, "ry"));
        assert!(r.is_on_curve());
        match get(case, "op") {
            "double" => assert_eq!(point(get(case, "px"), get(case, "py")).double(), r),
            "add" => assert_eq!(
                point(get(case, "px"), get(case, "py")) + point(get(case, "qx"), get(case, "qy")),
                r
            ),
            "scalar_multiply" => {
                assert_eq!(Point::generator().scalar_multiply(&be54(get(case, "k"))), r);
            }
            other => panic!("unknown op {other}"),
        }
    }
}

#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
fn signatures_match_bouncy_castle() {
    let cases = objects("signature_cases");
    assert_eq!(cases.len(), 20);
    let g = Point::generator();
    for case in cases {
        let h = be54(get(case, "h"));
        let d = Scalar::from_be_bytes(&be54(get(case, "d")));
        let e = Scalar::from_be_bytes(&be54(get(case, "e")));
        let (r, s) = signature431::sign(&h, &d, &e, g).expect("BC produced a signature");
        assert_eq!(r, be54(get(case, "r")));
        assert_eq!(s, be54(get(case, "s")));
        let q = point(get(case, "qx"), get(case, "qy"));
        assert!(signature431::verify(&h, &r, &s, q, g));
    }
}

/// Bouncy Castle's own `DSTU4145Test.test431()`: its own base point `P`, key `d`, the nonce its
/// signer drew from the test's fixed random bytes, and a 22-byte hash.
#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
fn bouncy_castle_test431_known_answer() {
    let k = kat();
    let p = point(get(k, "gx"), get(k, "gy"));
    assert!(p.is_on_curve());
    let hash = decode_hex(get(k, "h"));
    assert_eq!(hash.len(), 22);
    let d = Scalar::from_be_bytes(&be54(get(k, "d")));
    let e = Scalar::from_be_bytes(&be54(get(k, "e")));
    let q = point(get(k, "qx"), get(k, "qy"));
    assert_eq!(p.scalar_multiply(&be54(get(k, "d"))).negate(), q);
    let (r, s) = signature431::sign(&hash, &d, &e, p).expect("signature");
    assert_eq!(r, be54(get(k, "r")));
    assert_eq!(s, be54(get(k, "s")));
    assert!(signature431::verify(&hash, &r, &s, q, p));
}

#[test]
fn hash_to_field_keeps_a_short_hash_whole_and_masks_a_full_width_one() {
    let short = [0xABu8; 48];
    let mut want = [0u8; 54];
    want[6..].copy_from_slice(&short);
    assert_eq!(
        signature431::hash_to_field(&short),
        FieldElement::from_be_bytes(&want)
    );
    let full = [0xFFu8; 64];
    let mut masked = [0xFFu8; 54];
    masked[0] = 0x7F;
    assert_eq!(
        signature431::hash_to_field(&full),
        FieldElement::from_be_bytes(&masked)
    );
}

/// The point `(0, sqrt(b))` has order 2 on this curve (cofactor 2); `sqrt(b) = b^(2^430)`.
fn order_two_point() -> Point {
    let mut y = field(get(JSON, "b"));
    for _ in 0..430 {
        y = y.square();
    }
    let t2 = Point::Affine(FieldElement::ZERO, y);
    assert!(t2.is_on_curve(), "test setup: (0, sqrt(b)) is on the curve");
    t2
}

#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
fn verify_rejects_small_subgroup_and_off_curve_keys() {
    let g = Point::generator();
    let t2 = order_two_point();
    assert_eq!(t2.double(), Point::Infinity);
    let case = objects("signature_cases")[0];
    let h = be54(get(case, "h"));
    let r = be54(get(case, "r"));
    let s = be54(get(case, "s"));
    let q = point(get(case, "qx"), get(case, "qy"));
    assert!(signature431::verify(&h, &r, &s, q, g));
    for (name, bad) in [
        ("order 2", t2),
        ("order 2n", q + t2),
        (
            "off curve (0, 1)",
            Point::Affine(FieldElement::ZERO, FieldElement::ONE),
        ),
        ("infinity", Point::Infinity),
    ] {
        assert!(!signature431::verify(&h, &r, &s, bad, g), "{name}");
    }

    // The signature above is wrong for those keys anyway. These satisfy the equation itself, as
    // `r*Q` adds nothing: any `r` for infinity, an even one for the order-2 part of the others.
    let forged = (1..=u8::MAX).find_map(|k| {
        let mut s = [0u8; 54];
        s[53] = k;
        let Point::Affine(x, _) = g.scalar_multiply(&s) else {
            return None;
        };
        let mut r = signature431::hash_to_field(&h).multiply(x).to_be_bytes();
        r[0] &= 0x1F;
        (r[53] & 1 == 0).then_some((r, s))
    });
    let (r, s) = forged.expect("half of all r are even");
    assert!(!signature431::verify(&h, &r, &s, t2, g), "forged, order 2");
    assert!(
        !signature431::verify(&h, &r, &s, Point::Infinity, g),
        "forged, infinity"
    );
    let case = objects("signature_cases")
        .into_iter()
        .find(|c| be54(get(c, "r"))[53] & 1 == 0)
        .expect("a genuine signature with an even r");
    let (h, r, s) = (
        be54(get(case, "h")),
        be54(get(case, "r")),
        be54(get(case, "s")),
    );
    let q = point(get(case, "qx"), get(case, "qy"));
    assert!(signature431::verify(&h, &r, &s, q, g));
    assert!(
        !signature431::verify(&h, &r, &s, q + t2, g),
        "genuine even r, order 2n"
    );
}

#[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
#[test]
fn verify_rejects_out_of_range_signature_halves() {
    let g = Point::generator();
    let case = objects("signature_cases")[0];
    let h = be54(get(case, "h"));
    let r = be54(get(case, "r"));
    let s = be54(get(case, "s"));
    let q = point(get(case, "qx"), get(case, "qy"));
    let n = curve431::order();
    for (name, rr, ss) in [
        ("r = 0", [0u8; 54], s),
        ("s = 0", r, [0u8; 54]),
        ("r = n", n, s),
        ("s = n", r, n),
        ("r all ones", [0xFF; 54], s),
    ] {
        assert!(!signature431::verify(&h, &rr, &ss, q, g), "{name}");
    }
}

#[test]
fn scalar_add_and_multiply_wrap_mod_n() {
    let mut n_minus_1 = curve431::order();
    n_minus_1[53] -= 1;
    let minus_one = Scalar::from_be_bytes(&n_minus_1);
    let mut one_bytes = [0u8; 54];
    one_bytes[53] = 1;
    let one = Scalar::from_be_bytes(&one_bytes);
    assert!((&minus_one + &one).is_zero());
    assert_eq!(minus_one.multiply(&minus_one).to_be_bytes(), one_bytes);
}
