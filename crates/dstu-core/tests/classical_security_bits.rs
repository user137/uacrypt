//! T-334(a): each curve-based module's `CLASSICAL_SECURITY_BITS` equals the shared vector every
//! binding checks its own constants against (`tests/vectors/classical_security_bits.json`, D-124).

const VECTOR: &str = include_str!("vectors/classical_security_bits.json");

/// The number after `"name":` in the flat one-level JSON object above.
fn value(name: &str) -> u32 {
    let key = format!("\"{name}\":");
    let rest = &VECTOR[VECTOR.find(&key).expect("key in vector") + key.len()..];
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().expect("integer value")
}

#[test]
fn every_curve_module_reports_the_shared_classical_security_level() {
    assert_eq!(
        dstu_core::crypto_sign::CLASSICAL_SECURITY_BITS,
        value("sign")
    );
    assert_eq!(
        dstu_core::crypto_sign257::CLASSICAL_SECURITY_BITS,
        value("sign257")
    );
    assert_eq!(
        dstu_core::crypto_sign431::CLASSICAL_SECURITY_BITS,
        value("sign431")
    );
    assert_eq!(dstu_core::crypto_box::CLASSICAL_SECURITY_BITS, value("box"));
    assert_eq!(
        dstu_core::crypto_box384::CLASSICAL_SECURITY_BITS,
        value("box384")
    );
    assert_eq!(
        dstu_core::crypto_box512::CLASSICAL_SECURITY_BITS,
        value("box512")
    );
}

#[test]
fn the_legacy_curve_is_the_only_one_below_128_bits() {
    assert!(value("sign") < 128);
    for name in ["sign257", "sign431", "box", "box384", "box512"] {
        assert!(value(name) >= 128, "{name}");
    }
}
