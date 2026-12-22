//! GF(2^431) field arithmetic, reduced modulo the pentanomial `x^431 + x^5 + x^3 + x + 1` - the
//! field polynomial DSTU 4145-2002 lists for `m = 431` (No. 46 in its polynomial table) and Bouncy
//! Castle's `DSTU4145NamedCurves` `curves[9]` uses (`ECCurve.F2m(431, 1, 3, 5, ...)`).
//! `docs/TASKS.md` T-338, `docs/DECISIONS.md` D-280.
//!
//! Same shape and the same branchless discipline as [`super::gf2m257`] (`docs/DECISIONS.md` D-25),
//! widened to 7/14 limbs: a masked bit-serial multiply with the hardware `clmul` dispatch, squaring
//! by bit spreading, a two-pass folding `reduce` and a fixed addition chain for `invert`. No
//! secret-dependent branch or index anywhere below.

/// An element of GF(2^431): 7 little-endian 64-bit limbs. Bits 431..448 (the top 17 bits of the
/// last limb) are always zero for a canonical element - every operation below keeps them so.
// T-242: no derived `Debug` - a field element can carry secret-derived values.
#[derive(Clone, Copy, PartialEq, Eq, zeroize::Zeroize)]
pub struct FieldElement(pub(crate) [u64; 7]);

/// Bits of the last limb that belong to the field: `431 - 6 * 64 = 47`.
const TOP_MASK: u64 = (1 << 47) - 1;

impl core::fmt::Debug for FieldElement {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FieldElement(<redacted>)")
    }
}

impl core::ops::Add for FieldElement {
    type Output = Self;

    /// GF(2^431) addition is bitwise XOR - no carry, no reduction needed.
    fn add(self, other: Self) -> Self {
        FieldElement([
            self.0[0] ^ other.0[0],
            self.0[1] ^ other.0[1],
            self.0[2] ^ other.0[2],
            self.0[3] ^ other.0[3],
            self.0[4] ^ other.0[4],
            self.0[5] ^ other.0[5],
            self.0[6] ^ other.0[6],
        ])
    }
}

impl FieldElement {
    pub const ZERO: FieldElement = FieldElement([0; 7]);
    pub const ONE: FieldElement = FieldElement([1, 0, 0, 0, 0, 0, 0]);

    /// Whether bits 431..448 are zero, i.e. this is a field element at all - false only for a
    /// value built by [`Self::from_be_bytes`] from bytes `>= 2^431` (T-299).
    #[must_use]
    pub fn is_canonical(self) -> bool {
        self.0[6] & !TOP_MASK == 0
    }

    /// Builds a field element from a big-endian byte slice of at most 54 bytes. The caller must
    /// ensure the value is below `2^431` (see [`Self::is_canonical`]) - this does not reduce.
    #[must_use]
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = [0u64; 7];
        for (i, &byte) in bytes.iter().rev().take(56).enumerate() {
            limbs[i / 8] |= u64::from(byte) << ((i % 8) * 8);
        }
        FieldElement(limbs)
    }

    /// Big-endian encoding, fixed at 54 bytes (431 bits, rounded up to whole bytes).
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // deliberate: extracting one byte from a shifted limb
    pub fn to_be_bytes(self) -> [u8; 54] {
        let mut out = [0u8; 54];
        for (i, byte) in out.iter_mut().rev().enumerate() {
            *byte = (self.0[i / 8] >> ((i % 8) * 8)) as u8;
        }
        out
    }

    /// Dispatches to the hardware-`clmul` `poly_mul_wide_hw` when the CPU has it, else the
    /// portable masked `poly_mul_wide` - the same dispatch as `gf2m257::FieldElement::multiply`.
    #[must_use]
    pub fn multiply(self, other: Self) -> Self {
        debug_assert!(self.is_canonical() && other.is_canonical());
        #[cfg(all(
            feature = "std",
            not(kani),
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if crate::hazmat::gf2m_wide::clmul_native::feature_available() {
            // SAFETY: `feature_available()` just confirmed the CPU supports the target feature
            // `poly_mul_wide_hw` requires.
            let wide = unsafe { poly_mul_wide_hw(&self.0, &other.0) };
            return reduce(wide);
        }
        reduce(poly_mul_wide(&self.0, &other.0))
    }

    #[must_use]
    pub fn square(self) -> Self {
        debug_assert!(self.is_canonical());
        reduce(square_wide(&self.0))
    }

    /// `self^-1 = self^(2^431 - 2) = (self^(2^430 - 1))^2`, by Fermat's little theorem; returns
    /// `ZERO` for `ZERO`. With `T_k = self^(2^k - 1)`, `T_(a+b) = T_a^(2^b) * T_b`, the chain for
    /// `k = 430` is `1, 2, 3, 6, 12, 13, 26, 52, 53, 106, 107, 214, 215, 430` - fixed and public,
    /// the same on every call. Checked against a direct square-and-multiply oracle in `tests`.
    #[must_use]
    pub fn invert(self) -> Self {
        let sq_n = |mut x: Self, n: u32| -> Self {
            for _ in 0..n {
                x = x.square();
            }
            x
        };
        let t1 = self;
        let t2 = sq_n(t1, 1).multiply(t1);
        let t3 = sq_n(t2, 1).multiply(t1);
        let t6 = sq_n(t3, 3).multiply(t3);
        let t12 = sq_n(t6, 6).multiply(t6);
        let t13 = sq_n(t12, 1).multiply(t1);
        let t26 = sq_n(t13, 13).multiply(t13);
        let t52 = sq_n(t26, 26).multiply(t26);
        let t53 = sq_n(t52, 1).multiply(t1);
        let t106 = sq_n(t53, 53).multiply(t53);
        let t107 = sq_n(t106, 1).multiply(t1);
        let t214 = sq_n(t107, 107).multiply(t107);
        let t215 = sq_n(t214, 1).multiply(t1);
        let t430 = sq_n(t215, 215).multiply(t215);
        t430.square()
    }
}

/// Carry-less product of two 431-bit operands into 14 limbs (at most 861 significant bits), by the
/// masked right-to-left shift-and-add of `gf2m257::poly_mul_wide`.
fn poly_mul_wide(a: &[u64; 7], b: &[u64; 7]) -> [u64; 14] {
    let mut acc = [0u64; 14];
    let mut shifted = [0u64; 14];
    shifted[..7].copy_from_slice(b);

    for bit_index in 0..431u32 {
        let bit_value = (a[(bit_index / 64) as usize] >> (bit_index % 64)) & 1;
        // All-ones if the bit is 1, all-zeros otherwise; `black_box` keeps it a mask (D-225).
        let mask = core::hint::black_box(0u64.wrapping_sub(bit_value));
        for (acc_limb, s) in acc.iter_mut().zip(shifted.iter()) {
            *acc_limb ^= s & mask;
        }
        shl1(&mut shifted);
    }
    acc
}

/// Hardware carry-less `poly_mul_wide`: 49 pairwise 64x64->128 `clmul`s, same shape as
/// `gf2m257::poly_mul_wide_hw`.
#[cfg(all(feature = "std", target_arch = "x86_64"))]
#[target_feature(enable = "pclmulqdq")]
#[allow(
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
// deliberate: `_mm_set_epi64x`/`_mm_cvtsi128_si64` use `i64` purely as a bit container.
unsafe fn poly_mul_wide_hw(a: &[u64; 7], b: &[u64; 7]) -> [u64; 14] {
    use std::arch::x86_64::{
        _mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_set_epi64x, _mm_srli_si128,
    };
    let mut out = [0u64; 14];
    for i in 0..7 {
        for j in 0..7 {
            // SAFETY: this function itself requires `pclmulqdq`; callers gate on
            // `clmul_native::feature_available()` first.
            let ma = _mm_set_epi64x(0, a[i] as i64);
            let mb = _mm_set_epi64x(0, b[j] as i64);
            let prod = _mm_clmulepi64_si128(ma, mb, 0x00);
            out[i + j] ^= _mm_cvtsi128_si64(prod) as u64;
            out[i + j + 1] ^= _mm_cvtsi128_si64(_mm_srli_si128::<8>(prod)) as u64;
        }
    }
    out
}

/// `aarch64` sibling of the `x86_64` `poly_mul_wide_hw` above (`PMULL` via `vmull_p64`).
#[cfg(all(feature = "std", target_arch = "aarch64"))]
#[target_feature(enable = "aes")]
#[allow(clippy::cast_possible_truncation)]
// deliberate: `prod as u64` keeps the low half; the high half is taken by `prod >> 64`.
unsafe fn poly_mul_wide_hw(a: &[u64; 7], b: &[u64; 7]) -> [u64; 14] {
    use std::arch::aarch64::vmull_p64;
    let mut out = [0u64; 14];
    for i in 0..7 {
        for j in 0..7 {
            // SAFETY: this function itself requires `aes`/`PMULL`; callers gate on
            // `clmul_native::feature_available()` first.
            let prod: u128 = vmull_p64(a[i], b[j]);
            out[i + j] ^= prod as u64;
            out[i + j + 1] ^= (prod >> 64) as u64;
        }
    }
    out
}

/// The portable multiply alone, so tests keep exercising it on a CPU with `clmul`.
#[cfg(test)]
fn multiply_sw(a: FieldElement, b: FieldElement) -> FieldElement {
    reduce(poly_mul_wide(&a.0, &b.0))
}

/// Spreads the 32 bits of `x` to the even bit positions of a `u64` (`gf2m257::spread32to64`).
fn spread32to64(x: u32) -> u64 {
    let mut x = u64::from(x);
    x = (x | (x << 16)) & 0x0000_FFFF_0000_FFFF;
    x = (x | (x << 8)) & 0x00FF_00FF_00FF_00FF;
    x = (x | (x << 4)) & 0x0F0F_0F0F_0F0F_0F0F;
    x = (x | (x << 2)) & 0x3333_3333_3333_3333;
    x = (x | (x << 1)) & 0x5555_5555_5555_5555;
    x
}

/// Squares a 431-bit operand into its 14-limb wide product by spreading each bit to twice its
/// position - squaring is linear over GF(2).
fn square_wide(a: &[u64; 7]) -> [u64; 14] {
    let mut out = [0u64; 14];
    for (i, &limb) in a.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)] // deliberate: splitting a limb into halves
        let (lo, hi) = (limb as u32, (limb >> 32) as u32);
        out[2 * i] = spread32to64(lo);
        out[2 * i + 1] = spread32to64(hi);
    }
    out
}

/// Left-shifts a 14-limb little-endian array by 1 bit, in place.
fn shl1(x: &mut [u64; 14]) {
    let mut carry = 0u64;
    for limb in x.iter_mut() {
        let next_carry = *limb >> 63;
        *limb = (*limb << 1) | carry;
        carry = next_carry;
    }
}

/// `h XOR h<<1 XOR h<<3 XOR h<<5` over 7 limbs: the fold `x^(431+t) = x^(t+5) + x^(t+3) +
/// x^(t+1) + x^t`. The caller keeps `h` below 2^430, so the result stays below 2^435 and fits.
fn fold(h: &[u64; 7]) -> [u64; 7] {
    let mut out = *h;
    for s in [1u32, 3, 5] {
        out[0] ^= h[0] << s;
        for i in 1..7 {
            out[i] ^= (h[i] << s) | (h[i - 1] >> (64 - s));
        }
    }
    out
}

/// Reduces a wide product (at most 861 significant bits) modulo `x^431 + x^5 + x^3 + x + 1`.
///
/// **Pass 1.** `h1 = c >> 431` has at most `861 - 431 = 430` bits; `fold(h1)` at most 435 bits,
/// so `pass1 = (c mod 2^431) XOR fold(h1)` exceeds 431 bits by at most 4.
///
/// **Pass 2.** `h2 = pass1 >> 431` has at most 4 bits and its fold at most 9, both inside limb 0.
/// The result is below `2^431`: exactly two passes, by this bit count, run unconditionally.
fn reduce(c: [u64; 14]) -> FieldElement {
    let mut h1 = [0u64; 7];
    for (i, h) in h1.iter_mut().enumerate() {
        *h = (c[i + 6] >> 47) | (c[i + 7] << 17);
    }
    let folded = fold(&h1);
    let mut pass1 = [0u64; 7];
    for i in 0..7 {
        let lo = if i == 6 { c[6] & TOP_MASK } else { c[i] };
        pass1[i] = lo ^ folded[i];
    }

    let h2 = pass1[6] >> 47;
    pass1[6] &= TOP_MASK;
    pass1[0] ^= h2 ^ (h2 << 1) ^ (h2 << 3) ^ (h2 << 5);
    FieldElement(pass1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_element() -> impl Strategy<Value = FieldElement> {
        prop::array::uniform7(any::<u64>()).prop_map(|mut limbs| {
            limbs[6] &= TOP_MASK;
            FieldElement(limbs)
        })
    }

    /// Textbook long division by the pentanomial, one bit at a time from the top: an algorithm
    /// independent of `reduce`'s folding.
    fn reduce_naive(mut c: [u64; 14]) -> FieldElement {
        for bit in (431..896usize).rev() {
            if (c[bit / 64] >> (bit % 64)) & 1 == 1 {
                c[bit / 64] ^= 1 << (bit % 64);
                let t = bit - 431;
                for e in [t, t + 1, t + 3, t + 5] {
                    c[e / 64] ^= 1 << (e % 64);
                }
            }
        }
        FieldElement([c[0], c[1], c[2], c[3], c[4], c[5], c[6]])
    }

    #[test]
    fn reduce_matches_naive_at_boundaries() {
        for bit in [
            0u32, 1, 5, 46, 47, 63, 64, 383, 384, 430, 431, 435, 436, 447, 448, 640, 860,
        ] {
            let mut c = [0u64; 14];
            c[(bit / 64) as usize] = 1 << (bit % 64);
            assert_eq!(reduce(c), reduce_naive(c), "bit {bit}");
        }
    }

    #[test]
    fn square_wide_matches_multiply_wide_for_all_bits_set() {
        let a = [
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            TOP_MASK,
        ];
        assert_eq!(square_wide(&a), poly_mul_wide(&a, &a));
        assert_eq!(reduce(square_wide(&a)), reduce_naive(poly_mul_wide(&a, &a)));
    }

    #[test]
    fn spread32to64_places_each_bit_at_double_position() {
        for bit in 0..32u32 {
            assert_eq!(spread32to64(1 << bit), 1u64 << (2 * bit), "bit {bit}");
        }
    }

    fn invert_direct(a: FieldElement) -> FieldElement {
        let mut result = FieldElement::ONE;
        for _ in 0..430 {
            result = result.square().multiply(a);
        }
        result.square()
    }

    #[test]
    fn invert_of_one_and_zero() {
        assert_eq!(FieldElement::ONE.invert(), FieldElement::ONE);
        assert_eq!(FieldElement::ZERO.invert(), FieldElement::ZERO);
    }

    proptest! {
        #[test]
        fn reduce_matches_naive_for_random_wide_values(limbs in prop::array::uniform14(any::<u64>())) {
            let mut c = limbs;
            c[13] &= (1 << 29) - 1; // the real product has at most 861 bits
            prop_assert_eq!(reduce(c), reduce_naive(c));
        }

        #[test]
        fn invert_matches_invert_direct(a in arb_element()) {
            prop_assume!(a != FieldElement::ZERO);
            prop_assert_eq!(a.invert(), invert_direct(a));
            prop_assert_eq!(a.multiply(a.invert()), FieldElement::ONE);
        }

        #[test]
        fn multiply_matches_explicit_software_path(a in arb_element(), b in arb_element()) {
            prop_assert_eq!(a.multiply(b), multiply_sw(a, b));
        }

        #[test]
        fn square_matches_multiply(a in arb_element()) {
            prop_assert_eq!(a.square(), multiply_sw(a, a));
        }

        #[test]
        fn multiply_sw_is_commutative(a in arb_element(), b in arb_element()) {
            prop_assert_eq!(multiply_sw(a, b), multiply_sw(b, a));
        }

        #[test]
        fn multiply_sw_is_associative(a in arb_element(), b in arb_element(), c in arb_element()) {
            prop_assert_eq!(multiply_sw(multiply_sw(a, b), c), multiply_sw(a, multiply_sw(b, c)));
        }

        #[test]
        fn multiply_sw_distributes_over_add(a in arb_element(), b in arb_element(), c in arb_element()) {
            prop_assert_eq!(multiply_sw(a, b + c), multiply_sw(a, b) + multiply_sw(a, c));
        }

        #[test]
        fn multiply_sw_by_one_is_identity(a in arb_element()) {
            prop_assert_eq!(multiply_sw(a, FieldElement::ONE), a);
        }

        #[test]
        fn results_stay_canonical(a in arb_element(), b in arb_element()) {
            prop_assert!(a.multiply(b).is_canonical());
            prop_assert!(a.square().is_canonical());
        }
    }
}

/// T-341: `multiply`/`square` need canonical input (`reduce`'s width bound, and the portable and
/// hardware multiplies agreeing); debug builds check it.
#[cfg(all(test, debug_assertions))]
mod canonical_precondition_tests {
    use super::FieldElement;

    const NON_CANONICAL: FieldElement = FieldElement([0, 0, 0, 0, 0, 0, 1 << 47]);

    #[test]
    #[should_panic(expected = "is_canonical")]
    fn multiply_refuses_a_non_canonical_left_operand() {
        let _ = NON_CANONICAL.multiply(FieldElement::ONE);
    }

    #[test]
    #[should_panic(expected = "is_canonical")]
    fn multiply_refuses_a_non_canonical_right_operand() {
        let _ = FieldElement::ONE.multiply(NON_CANONICAL);
    }

    #[test]
    #[should_panic(expected = "is_canonical")]
    fn square_refuses_a_non_canonical_operand() {
        let _ = NON_CANONICAL.square();
    }
}
