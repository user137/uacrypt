//! T-200 Phase 4: attacker-supplied off-curve/small-subgroup public keys through `verify --key`,
//! at the real CLI/file boundary rather than the library's own in-process API. Previously deferred
//! ("these need constructed invalid curve points, real further work, not a same-session extension
//! of what's already spec'd from reading lib.rs alone") - implemented once the construction turned
//! out tractable: both DSTU 4145 curves reject a small-subgroup public key via an explicit
//! upfront `x == 0` check in `hazmat::dstu4145::signature{,257}::verify` (`docs/DECISIONS.md`
//! D-186's "general check" for m=257; T-189's original `x != 0` shortcut for m=163), reached before
//! `r`/`s` are ever examined - so any syntactically-valid signature bytes trigger the same
//! rejection path. This file constructs the curve's own order-2 point (`x = 0`, `y = sqrt(b)`) the
//! same way `crates/dstu-core/tests/dstu4145_signature{,257}.rs` already do at the library level,
//! encodes it into the typed verifying-key file `verify --key` reads (a correct check value, so it
//! reaches the curve checks - `docs/DECISIONS.md` D-212), and confirms the real binary rejects it.
//!
//! `dstu9041`/`crypto_box`'s own order-2/order-4 finding (T-183, `docs/DECISIONS.md` D-176) is a
//! different shape and stays deferred: it is about a compressed x-only point reconstructing to a
//! small-subgroup `R'` *inside `box-open`'s ciphertext decoding*, not about `PublicKey` bytes fed
//! to `box-seal --key`/`box-open --key` directly - attacking it at the CLI boundary means
//! constructing a crafted *sealed file* (crypto_box's own wire format), not a crafted key file, a
//! genuinely separate task.

mod support;
use support::{uacrypt, write_bytes, write_key, TempDir};

use dstu_core::hazmat::dstu4145::{curve163, curve257, curve431, gf2m163, gf2m257, gf2m431};

/// Left-pads an odd-length hex string with one `0` nibble first - the vector files store field
/// elements as plain big-integer hex with no fixed-width zero-padding, so a value whose top nibble
/// is small drops it entirely (confirmed by counting programmatically, not by eye, per this
/// project's own `CLAUDE.md` note on exactly this failure mode: `B_M163_HEX` is 41 hex digits, one
/// short of the 42 a zero-padded 21-byte value would have).
fn decode_hex(hex: &str) -> Vec<u8> {
    let padded;
    let hex = if hex.len() % 2 == 1 {
        padded = format!("0{hex}");
        &padded
    } else {
        hex
    };
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex in this file's own constant")
        })
        .collect()
}

/// `crates/dstu-core/tests/vectors/dstu4145/gf2m163.json`'s own `"b"` field - the curve's own
/// domain parameter, not attacker-controlled; copied here (not read via `include_str!` across
/// crates) so this file depends only on its own crate's public API.
const B_M163_HEX: &str = "5FF6108462A2DC8210AB403925E638A19C1455D21";

/// `crates/dstu-core/tests/vectors/dstu4145/gf2m257_arith.json`'s own `"curve": { "b": ... }`.
const B_M257_HEX: &str = "01CEF494720115657E18F938D7A7942394FF9425C1458C57861F9EEA6ADBE3BE10";

/// One byte short of a 21-byte big-endian scalar equal to 1 - used for both `r` and `s`, since the
/// order-2 rejection fires before either is examined for real (same construction
/// `dstu4145_signature.rs`'s own `t189_public_key_validation` module documents: "any nonzero r/s
/// that passes the basic length/range check reaches the x==0 rejection").
fn scalar_one_be(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    v[len - 1] = 1;
    v
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn verify_rejects_order_two_public_key_m163() {
    // y = sqrt(b) = b^(2^162) - squaring is a bijection over GF(2^163) (Frobenius has order 163).
    let b = gf2m163::FieldElement::from_be_bytes(&decode_hex(B_M163_HEX));
    let mut y = b;
    for _ in 0..162 {
        y = y.square();
    }
    assert_eq!(y.square(), b, "constructed y must satisfy y^2 = b");

    let q = curve163::Point::Affine(gf2m163::FieldElement::from_be_bytes(&[0u8; 21]), y);
    assert!(
        q.is_on_curve(),
        "constructed order-2 point must be on-curve"
    );

    let dir = TempDir::new("off_curve_m163");
    let key_path = dir.file("attacker.key");
    let mut key_bytes = Vec::new();
    if let curve163::Point::Affine(x, y) = q {
        key_bytes.extend_from_slice(&x.to_be_bytes());
        key_bytes.extend_from_slice(&y.to_be_bytes());
    }
    assert_eq!(key_bytes.len(), 42, "42-byte uncompressed x||y");
    write_key(&key_path, "uacrypt-sign163-public", &key_bytes);

    let msg_path = dir.file("msg.bin");
    write_bytes(
        &msg_path,
        b"arbitrary message - rejection does not depend on it",
    );
    let sig_path = dir.file("sig.bin");
    let mut sig = scalar_one_be(21);
    sig.extend(scalar_one_be(21));
    assert_eq!(sig.len(), 42);
    write_bytes(&sig_path, &sig);

    let r = uacrypt([
        "verify",
        "--key",
        key_path.to_str().unwrap(),
        "--in",
        msg_path.to_str().unwrap(),
        "--sig",
        sig_path.to_str().unwrap(),
    ]);
    assert!(
        r.failure(),
        "an order-2 (small-subgroup) m=163 public key must never verify, regardless of r/s"
    );
    // Must be the real signature-verification rejection (proves the x==0 check itself fired),
    // not WrongLength/SignVerifyUnsupportedCurve from some earlier parse step rejecting the file
    // for an unrelated reason and never reaching the check this test exists to exercise.
    assert!(
        r.stderr
            .contains("signature does not verify - message, signature, or key do not match"),
        "stderr={}",
        r.stderr
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn verify_rejects_order_two_public_key_m257() {
    // y = sqrt(b) = b^(2^256) - Frobenius has order 257 over GF(2^257).
    let b = gf2m257::FieldElement::from_be_bytes(&decode_hex(B_M257_HEX));
    let mut y = b;
    for _ in 0..256 {
        y = y.square();
    }
    assert_eq!(y.square(), b, "constructed y must satisfy y^2 = b");

    let q = curve257::Point::Affine(gf2m257::FieldElement::from_be_bytes(&[0u8; 33]), y);
    assert!(
        q.is_on_curve(),
        "constructed order-2 point must be on-curve"
    );

    let dir = TempDir::new("off_curve_m257");
    let key_path = dir.file("attacker.key");
    let mut key_bytes = Vec::new();
    if let curve257::Point::Affine(x, y) = q {
        key_bytes.extend_from_slice(&x.to_be_bytes());
        key_bytes.extend_from_slice(&y.to_be_bytes());
    }
    assert_eq!(key_bytes.len(), 66, "66-byte uncompressed x||y");
    write_key(&key_path, "uacrypt-sign257-public", &key_bytes);

    let msg_path = dir.file("msg.bin");
    write_bytes(
        &msg_path,
        b"arbitrary message - rejection does not depend on it",
    );
    let sig_path = dir.file("sig.bin");
    let mut sig = scalar_one_be(33);
    sig.extend(scalar_one_be(33));
    assert_eq!(sig.len(), 66);
    write_bytes(&sig_path, &sig);

    let r = uacrypt([
        "verify",
        "--key",
        key_path.to_str().unwrap(),
        "--in",
        msg_path.to_str().unwrap(),
        "--sig",
        sig_path.to_str().unwrap(),
    ]);
    assert!(
        r.failure(),
        "an order-2 (small-subgroup) m=257 public key must never verify, regardless of r/s"
    );
    assert!(
        r.stderr
            .contains("signature does not verify - message, signature, or key do not match"),
        "stderr={}",
        r.stderr
    );
}

/// DSTU 4145-2002 Table Г.1, m=431 `B` (the same bytes as `curve431`'s private `b()`).
const B_M431: [u8; 54] = [
    0x03, 0xCE, 0x10, 0x49, 0x0F, 0x6A, 0x70, 0x8F, 0xC2, 0x6D, 0xFE, 0x8C, 0x3D, 0x27, 0xC4, 0xF9,
    0x4E, 0x69, 0x01, 0x34, 0xD5, 0xBF, 0xF9, 0x88, 0xD8, 0xD2, 0x8A, 0xAE, 0xAE, 0xDE, 0x97, 0x59,
    0x36, 0xC6, 0x6B, 0xAC, 0x53, 0x6B, 0x18, 0xAE, 0x2D, 0xC3, 0x12, 0xCA, 0x49, 0x31, 0x17, 0xDA,
    0xA4, 0x69, 0xC6, 0x40, 0xCA, 0xF3,
];

#[test]
#[cfg_attr(
    miri,
    ignore = "spawns the real uacrypt binary - Miri cannot run a subprocess"
)]
fn verify_rejects_order_two_public_key_m431() {
    // y = sqrt(b) = b^(2^430) - Frobenius has order 431 over GF(2^431).
    let b = gf2m431::FieldElement::from_be_bytes(&B_M431);
    let mut y = b;
    for _ in 0..430 {
        y = y.square();
    }
    assert_eq!(y.square(), b, "constructed y must satisfy y^2 = b");

    let q = curve431::Point::Affine(gf2m431::FieldElement::from_be_bytes(&[0u8; 54]), y);
    assert!(
        q.is_on_curve(),
        "constructed order-2 point must be on-curve"
    );

    let dir = TempDir::new("off_curve_m431");
    let key_path = dir.file("attacker.key");
    let mut key_bytes = Vec::new();
    if let curve431::Point::Affine(x, y) = q {
        key_bytes.extend_from_slice(&x.to_be_bytes());
        key_bytes.extend_from_slice(&y.to_be_bytes());
    }
    assert_eq!(key_bytes.len(), 108, "108-byte uncompressed x||y");
    write_key(&key_path, "uacrypt-sign431-public", &key_bytes);

    let msg_path = dir.file("msg.bin");
    write_bytes(
        &msg_path,
        b"arbitrary message - rejection does not depend on it",
    );
    let sig_path = dir.file("sig.bin");
    let mut sig = scalar_one_be(54);
    sig.extend(scalar_one_be(54));
    assert_eq!(sig.len(), 108);
    write_bytes(&sig_path, &sig);

    let r = uacrypt([
        "verify",
        "--key",
        key_path.to_str().unwrap(),
        "--in",
        msg_path.to_str().unwrap(),
        "--sig",
        sig_path.to_str().unwrap(),
    ]);
    assert!(
        r.failure(),
        "an order-2 (small-subgroup) m=431 public key must never verify, regardless of r/s"
    );
    assert!(
        r.stderr
            .contains("signature does not verify - message, signature, or key do not match"),
        "stderr={}",
        r.stderr
    );
}
