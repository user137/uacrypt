//! Scalar (mod `n`) integer arithmetic for `m=431` DSTU 4145 signing - `curve431`'s group order,
//! unrelated to `gf2m431::FieldElement`'s polynomial arithmetic. `scalar257`'s branchless shape,
//! widened to 7/14 limbs. `docs/TASKS.md` T-338.

use crate::hazmat::limb::{adc, mac, sbb};
use zeroize::{Zeroize, Zeroizing};

// Not `ZeroizeOnDrop` - see `scalar::Scalar`'s own comment on why (`Copy` + `Drop` is E0184).
// T-242: no derived `Debug` - a `Scalar` holds the signing key `d` or the nonce `e`.
#[derive(Clone, Copy, PartialEq, Eq, Zeroize)]
pub struct Scalar([u64; 7]);

impl core::fmt::Debug for Scalar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Scalar(<redacted>)")
    }
}

impl Scalar {
    /// Builds a scalar from a big-endian byte slice of at most 54 bytes. The caller must ensure
    /// the value is already below `n` - this does not reduce.
    #[must_use]
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        Scalar(limbs_from_be_bytes(bytes))
    }

    #[must_use]
    pub fn to_be_bytes(self) -> [u8; 54] {
        let mut out = [0u8; 54];
        self.write_be_bytes(&mut out);
        out
    }

    /// [`Self::to_be_bytes`] for a secret scalar: written in place, wiped on drop (T-340).
    pub(crate) fn secret_be_bytes(&self) -> Zeroizing<[u8; 54]> {
        let mut out = Zeroizing::new([0u8; 54]);
        self.write_be_bytes(&mut out);
        out
    }

    #[allow(clippy::cast_possible_truncation)] // deliberate: extracting one byte from a shifted limb
    fn write_be_bytes(&self, out: &mut [u8; 54]) {
        for (i, byte) in out.iter_mut().rev().enumerate() {
            *byte = (self.0[i / 8] >> ((i % 8) * 8)) as u8;
        }
    }

    #[must_use]
    pub fn is_zero(self) -> bool {
        self.0 == [0; 7]
    }

    /// `curve431::order()` as little-endian limbs, a literal so no byte-decoding loop runs on
    /// each use (`scalar431::Scalar::Add::add` stays jump-free in `cargo xtask asm-check`).
    /// `n_limbs_match_order` ties it to `order()`.
    const N: [u64; 7] = [
        0xD90C_7A95_1105_04CF,
        0x2F81_AA8A_1FCB_AF80,
        0x4580_09A8_C0A7_24F0,
        0xFFFF_FFFF_FFBA_3175,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0x0000_3FFF_FFFF_FFFF,
    ];

    fn n() -> [u64; 7] {
        Self::N
    }

    /// The scalar of a big-endian 54-byte candidate, only if it lies in `[1, n)` (T-122): the
    /// range check is the borrow of `candidate - n`, not a byte-wise compare that would exit at
    /// the first differing byte of a secret.
    #[must_use]
    pub(crate) fn from_candidate_bytes(bytes: &[u8; 54]) -> Option<Self> {
        let limbs = Zeroizing::new(limbs_from_be_bytes(bytes));
        let (diff, borrow) = sub7(*limbs, Self::n());
        drop(Zeroizing::new(diff));
        let in_range = borrow == 1;
        let nonzero = limbs.iter().fold(0, |acc, &l| acc | l) != 0;
        (in_range && nonzero).then_some(Scalar(*limbs))
    }

    #[must_use]
    pub fn multiply(&self, other: &Self) -> Self {
        // T-340: `r*d` gives `d` (`r` is public), so the wide product is wiped.
        let mut product = Zeroizing::new([0u64; 14]);
        mul7(&self.0, &other.0, &mut product);
        Scalar(reduce_mod_n(&product))
    }

    /// Reduces an arbitrary-length big-endian byte string mod `n` (bit-serial restoring
    /// reduction). `crypto_sign431` feeds it a 64-byte `Kupyna512Kmac` output: 512 bits against
    /// the 430-bit `n` leaves a bias of about `2^-82`.
    #[must_use]
    #[inline(never)] // a symbol of its own for `cargo xtask asm-check` (T-341)
    pub(crate) fn reduce_wide_bytes(bytes: &[u8]) -> Self {
        let n = Self::n();
        let mut r = Zeroizing::new([0u64; 7]);
        for &byte in bytes {
            for bit in (0..8).rev() {
                *r = shl1_or(*r, u64::from((byte >> bit) & 1));
                *r = cond_sub_if_ge(*r, n);
            }
        }
        Scalar(*r)
    }
}

impl core::ops::Add for &Scalar {
    type Output = Scalar;

    /// Integer addition mod `n`. Both operands are below `n < 2^430`, so the 448-bit sum never
    /// carries out.
    fn add(self, other: Self) -> Scalar {
        let (sum, _carry) = add7(self.0, other.0);
        Scalar(cond_sub_if_ge(sum, Scalar::n()))
    }
}

fn limbs_from_be_bytes(bytes: &[u8]) -> [u64; 7] {
    let mut limbs = [0u64; 7];
    for (i, &byte) in bytes.iter().rev().take(56).enumerate() {
        limbs[i / 8] |= u64::from(byte) << ((i % 8) * 8);
    }
    limbs
}

fn add7(a: [u64; 7], b: [u64; 7]) -> ([u64; 7], u64) {
    let mut out = [0u64; 7];
    let mut carry = 0u64;
    for i in 0..7 {
        (out[i], carry) = adc(a[i], b[i], carry);
    }
    (out, carry)
}

/// 7-limb subtract with borrow-out (`1` if `a < b`).
fn sub7(a: [u64; 7], b: [u64; 7]) -> ([u64; 7], u64) {
    let mut out = [0u64; 7];
    let mut borrow = 0u64;
    for i in 0..7 {
        (out[i], borrow) = sbb(a[i], b[i], borrow);
    }
    (out, borrow)
}

/// `a - b` if `a >= b`, otherwise `a` - a constant-time select on the borrow.
fn cond_sub_if_ge(a: [u64; 7], b: [u64; 7]) -> [u64; 7] {
    let (diff, borrow) = sub7(a, b);
    // `black_box` keeps the mask from becoming a branch (D-225).
    let mask = core::hint::black_box(borrow.wrapping_sub(1));
    let mut out = [0u64; 7];
    for i in 0..7 {
        out[i] = a[i] ^ (mask & (a[i] ^ diff[i]));
    }
    out
}

fn mul7(a: &[u64; 7], b: &[u64; 7], out: &mut [u64; 14]) {
    for i in 0..7 {
        let mut carry = 0u64;
        for j in 0..7 {
            (out[i + j], carry) = mac(out[i + j], a[i], b[j], carry);
        }
        out[i + 7] = carry;
    }
}

/// Reduces a 14-limb product mod `n` by restoring division over all `14 * 64` bits. `r` stays
/// below `n < 2^430`, so `2r + 1 < 2^431` fits the 7 limbs before each conditional subtract.
fn reduce_mod_n(product: &[u64; 14]) -> [u64; 7] {
    let n = Scalar::n();
    let mut r = Zeroizing::new([0u64; 7]);
    for limb in product.iter().rev() {
        for bit in (0..64).rev() {
            *r = shl1_or(*r, (limb >> bit) & 1);
            *r = cond_sub_if_ge(*r, n);
        }
    }
    *r
}

fn shl1_or(x: [u64; 7], bit: u64) -> [u64; 7] {
    let mut out = [0u64; 7];
    let mut carry = bit;
    for i in 0..7 {
        out[i] = (x[i] << 1) | carry;
        carry = x[i] >> 63;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::curve431;
    use super::{limbs_from_be_bytes, Scalar};

    #[test]
    fn n_limbs_match_order() {
        assert_eq!(Scalar::N, limbs_from_be_bytes(&curve431::order()));
    }

    fn n_minus(k: u8) -> [u8; 54] {
        let mut b = curve431::order();
        b[53] -= k;
        b
    }

    #[test]
    fn candidates_outside_one_to_n_are_rejected() {
        assert!(Scalar::from_candidate_bytes(&[0u8; 54]).is_none());
        assert!(Scalar::from_candidate_bytes(&curve431::order()).is_none());
        assert!(Scalar::from_candidate_bytes(&[0xFF; 54]).is_none());
        assert!(Scalar::from_candidate_bytes(&n_minus(1)).is_some());
        let mut one = [0u8; 54];
        one[53] = 1;
        assert!(Scalar::from_candidate_bytes(&one).is_some());
    }

    #[test]
    fn reduce_wide_bytes_reduces_n_and_its_multiples_to_zero() {
        assert!(Scalar::reduce_wide_bytes(&curve431::order()).is_zero());
        let mut padded = [0u8; 64];
        padded[10..].copy_from_slice(&n_minus(1));
        assert_eq!(Scalar::reduce_wide_bytes(&padded).to_be_bytes(), n_minus(1));
        let mut n_plus_one = [0u8; 64];
        n_plus_one[10..].copy_from_slice(&curve431::order());
        n_plus_one[63] += 1;
        let mut one = [0u8; 54];
        one[53] = 1;
        assert_eq!(Scalar::reduce_wide_bytes(&n_plus_one).to_be_bytes(), one);
    }

    #[test]
    fn add_and_multiply_wrap_mod_n() {
        let minus_one = Scalar::from_be_bytes(&n_minus(1));
        let mut one_bytes = [0u8; 54];
        one_bytes[53] = 1;
        let one = Scalar::from_be_bytes(&one_bytes);
        assert!((&minus_one + &one).is_zero());
        assert_eq!(minus_one.multiply(&minus_one).to_be_bytes(), one_bytes);
        let minus_two = Scalar::from_be_bytes(&n_minus(2));
        assert_eq!(
            (&minus_one + &minus_one).to_be_bytes(),
            minus_two.to_be_bytes()
        );
    }
}
