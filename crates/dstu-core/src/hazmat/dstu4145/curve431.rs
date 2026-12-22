//! DSTU 4145-2002's `m=431` curve: `y^2 + xy = x^3 + a*x^2 + b` over GF(2^431) with `a = 1`, `b`
//! and the order `n` from the standard's own table (Table Г.1, row `m = 431`), cofactor 2. The
//! standard prints no base point; `G` is Bouncy Castle's `DSTU4145NamedCurves` `points[9]`,
//! checked to equal cryptonite's `DSTU4145_PARAMS_M431_PB` and to have order `n`
//! (`tests/dstu4145_m431.rs`). `docs/TASKS.md` T-338, `docs/DECISIONS.md` D-280.
//!
//! `a = 1` as in `curve163`, so `double`/`add`/`is_on_curve` carry `curve163`'s `+1`/`+x^2` terms;
//! the Montgomery ladder and its y-recovery are `a`-independent and mirror `curve257`'s. Same
//! public/secret split as both: `double`/`add`/`is_on_curve` branch on public data only;
//! `scalar_multiply` is the constant-time path, used for secret and public scalars alike.

use super::gf2m431::FieldElement;
use zeroize::{Zeroize, Zeroizing};

fn b() -> FieldElement {
    FieldElement::from_be_bytes(&[
        0x03, 0xCE, 0x10, 0x49, 0x0F, 0x6A, 0x70, 0x8F, 0xC2, 0x6D, 0xFE, 0x8C, 0x3D, 0x27, 0xC4,
        0xF9, 0x4E, 0x69, 0x01, 0x34, 0xD5, 0xBF, 0xF9, 0x88, 0xD8, 0xD2, 0x8A, 0xAE, 0xAE, 0xDE,
        0x97, 0x59, 0x36, 0xC6, 0x6B, 0xAC, 0x53, 0x6B, 0x18, 0xAE, 0x2D, 0xC3, 0x12, 0xCA, 0x49,
        0x31, 0x17, 0xDA, 0xA4, 0x69, 0xC6, 0x40, 0xCA, 0xF3,
    ])
}

fn gx() -> FieldElement {
    FieldElement::from_be_bytes(&[
        0x1A, 0x62, 0xBA, 0x79, 0xD9, 0x81, 0x33, 0xA1, 0x6B, 0xBA, 0xE7, 0xED, 0x9A, 0x8E, 0x03,
        0xC3, 0x2E, 0x08, 0x24, 0xD5, 0x7A, 0xEF, 0x72, 0xF8, 0x89, 0x86, 0x87, 0x4E, 0x5A, 0xAE,
        0x49, 0xC2, 0x7B, 0xED, 0x49, 0xA2, 0xA9, 0x50, 0x58, 0x06, 0x84, 0x26, 0xC2, 0x17, 0x1E,
        0x99, 0xFD, 0x3B, 0x43, 0xC5, 0x94, 0x7C, 0x85, 0x7D,
    ])
}

fn gy() -> FieldElement {
    FieldElement::from_be_bytes(&[
        0x70, 0xB5, 0xE1, 0xE1, 0x40, 0x31, 0xC1, 0xF7, 0x0B, 0xBE, 0xFE, 0x96, 0xBD, 0xDE, 0x66,
        0xF4, 0x51, 0x75, 0x4B, 0x4C, 0xA5, 0xF4, 0x8D, 0xA2, 0x41, 0xF3, 0x31, 0xAA, 0x39, 0x6B,
        0x8D, 0x18, 0x39, 0xA8, 0x55, 0xC1, 0x76, 0x9B, 0x1E, 0xA1, 0x4B, 0xA5, 0x33, 0x08, 0xB5,
        0xE2, 0x72, 0x37, 0x24, 0xE0, 0x90, 0xE0, 0x2D, 0xB9,
    ])
}

/// The order `n` of the base point (big-endian, 54 bytes): DSTU 4145-2002 Table Г.1, equal to
/// Bouncy Castle's `n` for `curves[9]`. 430 bits long. An ordinary integer modulus for scalar
/// arithmetic, not a field element.
#[must_use]
pub fn order() -> [u8; 54] {
    [
        0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBA, 0x31, 0x75,
        0x45, 0x80, 0x09, 0xA8, 0xC0, 0xA7, 0x24, 0xF0, 0x2F, 0x81, 0xAA, 0x8A, 0x1F, 0xCB, 0xAF,
        0x80, 0xD9, 0x0C, 0x7A, 0x95, 0x11, 0x05, 0x04, 0xCF,
    ]
}

/// An affine point on the curve, or the point at infinity (the group identity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    Infinity,
    Affine(FieldElement, FieldElement),
}

impl Point {
    #[must_use]
    pub fn generator() -> Self {
        Point::Affine(gx(), gy())
    }

    /// `-P`: `(x, y) -> (x, x + y)`.
    #[must_use]
    pub fn negate(self) -> Self {
        match self {
            Point::Infinity => Point::Infinity,
            Point::Affine(x, y) => Point::Affine(x, x + y),
        }
    }

    /// Checks `y^2 + xy == x^3 + x^2 + b`. `Infinity` and a non-canonical coordinate (T-299) are
    /// not points. Public-data check.
    #[must_use]
    pub fn is_on_curve(self) -> bool {
        match self {
            Point::Infinity => false,
            Point::Affine(x, y) if !x.is_canonical() || !y.is_canonical() => false,
            Point::Affine(x, y) => {
                let lhs = y.square() + x.multiply(y);
                let rhs = x.multiply(x.square()) + x.square() + b();
                lhs == rhs
            }
        }
    }

    /// Affine doubling for `a = 1` (`curve163::double`'s formula). Public data only.
    #[must_use]
    pub fn double(self) -> Self {
        match self {
            Point::Infinity => Point::Infinity,
            Point::Affine(x1, y1) => {
                if x1 == FieldElement::ZERO {
                    return Point::Infinity;
                }
                let lambda = x1 + y1.multiply(x1.invert());
                let x3 = lambda.square() + lambda + FieldElement::ONE;
                let y3 = x1.square() + (lambda + FieldElement::ONE).multiply(x3);
                Point::Affine(x3, y3)
            }
        }
    }

    /// Constant-time `k * self`, `k` a big-endian 54-byte scalar below `2^431` (every scalar
    /// here is below `n < 2^430`). The López-Dahab Montgomery ladder and y-recovery of
    /// `curve257::scalar_multiply` (`Guide to Elliptic Curve Cryptography`, Algorithm 3.40),
    /// over 431 iterations, with the same boundary handling (`docs/DECISIONS.md` D-110/T-152):
    /// `k*P = Infinity` when `z1 = 0`, and the `z2 = 0` case (`k*P = -P`) selected without a branch.
    #[must_use]
    pub fn scalar_multiply(self, k: &[u8; 54]) -> Self {
        match self {
            Point::Infinity => Point::Infinity,
            Point::Affine(x, y) => {
                // T-340: projective coordinates of a secret multiple leak bits of the scalar.
                let mut state = Zeroizing::new(Ladder {
                    x1: FieldElement::ONE,
                    z1: FieldElement::ZERO, // (x1 : z1) = Infinity
                    x2: x,
                    z2: FieldElement::ONE, // (x2 : z2) = P
                    t1: FieldElement::ZERO,
                    t2: FieldElement::ZERO,
                });
                let l = &mut *state;

                for i in (0..431u32).rev() {
                    let swap = bit_at(k, i) ^ 1;
                    cswap(swap, &mut l.x1, &mut l.x2);
                    cswap(swap, &mut l.z1, &mut l.z2);

                    l.t1 = l.z1;
                    l.z1 = (l.x1.multiply(l.z2) + l.x2.multiply(l.z1)).square();
                    l.x1 = x.multiply(l.z1) + l.x1.multiply(l.x2).multiply(l.t1).multiply(l.z2);
                    l.t2 = l.x2;
                    l.x2 = l.x2.square().square() + b().multiply(l.z2.square().square());
                    l.z2 = l.t2.square().multiply(l.z2.square());

                    cswap(swap, &mut l.x1, &mut l.x2);
                    cswap(swap, &mut l.z1, &mut l.z2);
                }

                if is_zero_mask(l.z1) != 0 {
                    return Point::Infinity;
                }

                let z1_inv = Zeroizing::new(l.z1.invert());
                let z2_inv = Zeroizing::new(l.z2.invert());
                let x1_affine = l.x1.multiply(*z1_inv);
                let x2_affine = l.x2.multiply(*z2_inv);
                let t1 = x1_affine + x;
                let t2 = x2_affine + x;
                let inner = t1.multiply(t2) + x.square() + y;
                let y1_affine_formula = x.invert().multiply(t1).multiply(inner) + y;
                let y1_affine = select(is_zero_mask(l.z2), x + y, y1_affine_formula);

                Point::Affine(x1_affine, y1_affine)
            }
        }
    }
}

impl core::ops::Add for Point {
    type Output = Self;

    /// Affine addition for `a = 1` (`curve163::add`'s formula). Public data only.
    fn add(self, other: Self) -> Self {
        match (self, other) {
            (Point::Infinity, q) => q,
            (p, Point::Infinity) => p,
            (Point::Affine(x1, y1), Point::Affine(x2, y2)) => {
                if x1 == x2 {
                    if y1 == y2 {
                        return self.double();
                    }
                    return Point::Infinity;
                }
                let lambda = (y1 + y2).multiply((x1 + x2).invert());
                let x3 = lambda.square() + lambda + x1 + x2 + FieldElement::ONE;
                let y3 = lambda.multiply(x1 + x3) + x3 + y1;
                Point::Affine(x3, y3)
            }
        }
    }
}

fn bit_at(bytes: &[u8; 54], i: u32) -> u64 {
    let byte_index = 53 - (i / 8) as usize;
    u64::from((bytes[byte_index] >> (i % 8)) & 1)
}

/// Constant-time conditional swap.
/// [`Point::scalar_multiply`]'s working values, in one place so one wipe covers them.
#[derive(Zeroize)]
struct Ladder {
    x1: FieldElement,
    z1: FieldElement,
    x2: FieldElement,
    z2: FieldElement,
    t1: FieldElement,
    t2: FieldElement,
}

fn cswap(swap: u64, a: &mut FieldElement, b: &mut FieldElement) {
    // `black_box` keeps the mask from becoming a branch (D-225).
    let mask = core::hint::black_box(0u64.wrapping_sub(swap));
    for i in 0..7 {
        let t = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= t;
        b.0[i] ^= t;
    }
}

/// All-ones if `a` is zero, else all-zeros, without a branch.
fn is_zero_mask(a: FieldElement) -> u64 {
    let combined = a.0.iter().fold(0, |acc, &l| acc | l);
    let is_nonzero = (combined | combined.wrapping_neg()) >> 63;
    // `black_box` keeps the mask from becoming a branch (D-225).
    core::hint::black_box(0u64.wrapping_sub(1 ^ is_nonzero))
}

/// Constant-time select: `if_mask` where `mask` is all-ones, else `otherwise`.
fn select(mask: u64, if_mask: FieldElement, otherwise: FieldElement) -> FieldElement {
    let mut out = [0u64; 7];
    for ((out_limb, a), b) in out.iter_mut().zip(if_mask.0.iter()).zip(otherwise.0.iter()) {
        *out_limb = b ^ (mask & (a ^ b));
    }
    FieldElement(out)
}
