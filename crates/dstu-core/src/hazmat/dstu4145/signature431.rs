//! DSTU 4145-2002 sign/verify for `m=431` - the algorithm of `signature257`, built on
//! `gf2m431`/`curve431`/`scalar431`. `docs/TASKS.md` T-338, `docs/DECISIONS.md` D-280.
//!
//! `verify` validates the public key with the general subgroup check `q * n == Infinity`, as
//! `signature257` does: it holds for any cofactor (2 here) without listing the small subgroup.
//! Public data throughout, so ordinary branches and `==` are fine in `verify`.

use super::curve431::{self, Point};
use super::gf2m431::FieldElement;
use super::scalar431::Scalar;

/// `signature257::hash_to_field` widened to 54 bytes: the hash's last `min(len, 54)` bytes as a
/// big-endian integer, masked to 431 bits when a full 54 bytes are taken. A digest shorter than
/// the field (`crypto_sign431`'s 48-byte Kupyna-384) is kept whole.
#[must_use]
pub fn hash_to_field(hash: &[u8]) -> FieldElement {
    let take = hash.len().min(54);
    let mut bytes = [0u8; 54];
    bytes[54 - take..].copy_from_slice(&hash[hash.len() - take..]);
    bytes[0] &= 0x7F; // bit 431 and above are not field bits
    FieldElement::from_be_bytes(&bytes)
}

/// `truncate(y, n.bit_length() - 1)`. `n` (`curve431::order()`) begins `0x3F 0xFF`, so its bit
/// length is 430 and this keeps the low **429** bits: byte 0 holds bits 424..431, of which bits
/// 424..428 stay (`0x1F`). Derived from `n`, not from `m` (the T-199 bug class). Since
/// `n >= 2^429`, the output is below `n` for every `y`: see
/// `truncate_429_output_is_always_below_n`.
fn truncate_429(y: FieldElement) -> [u8; 54] {
    let mut bytes = y.to_be_bytes();
    bytes[0] &= 0x1F;
    bytes
}

fn is_zero(bytes: &[u8; 54]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// `verifySignature`, `m=431`. `hash` is an already-computed message digest.
#[must_use]
#[allow(clippy::many_single_char_names)] // r, s, q, g, h, n match the pseudocode doc's own names
pub fn verify(hash: &[u8], r: &[u8; 54], s: &[u8; 54], q: Point, g: Point) -> bool {
    let n = curve431::order();
    if is_zero(r) || is_zero(s) || r >= &n || s >= &n {
        return false;
    }
    if !q.is_on_curve() || q.scalar_multiply(&n) != Point::Infinity {
        return false;
    }

    let mut h = hash_to_field(hash);
    if h == FieldElement::ZERO {
        h = FieldElement::ONE;
    }

    let Point::Affine(rx, _) = g.scalar_multiply(s) + q.scalar_multiply(r) else {
        return false;
    };
    &truncate_429(h.multiply(rx)) == r
}

/// `generateSignature`, `m=431`. `e` is the caller-supplied ephemeral scalar - fresh and secret
/// per signature, see `signature::sign`. `None` on a degenerate `e` (zero `r` or `s`).
#[must_use]
#[allow(clippy::many_single_char_names)] // r, s, d, e, h match the pseudocode doc's own names
pub fn sign(hash: &[u8], d: &Scalar, e: &Scalar, g: Point) -> Option<([u8; 54], [u8; 54])> {
    let mut h = hash_to_field(hash);
    if h == FieldElement::ZERO {
        h = FieldElement::ONE;
    }

    // T-302: the byte copy of the nonce is wiped on drop.
    let e_bytes = e.secret_be_bytes();
    let Point::Affine(fe_x, _) = g.scalar_multiply(&e_bytes) else {
        return None;
    };
    if fe_x == FieldElement::ZERO {
        return None;
    }

    let r_bytes = truncate_429(h.multiply(fe_x));
    if is_zero(&r_bytes) {
        return None;
    }
    let r = Scalar::from_be_bytes(&r_bytes);
    // T-340: `r*d` gives `d`, as `r` is public.
    let rd = zeroize::Zeroizing::new(r.multiply(d));
    let s = &*rd + e;
    if s.is_zero() {
        return None;
    }
    Some((r_bytes, s.to_be_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_429_output_is_always_below_n() {
        let all_ones = FieldElement::from_be_bytes(&[0xFFu8; 54]);
        assert!(truncate_429(all_ones) < curve431::order());
        let mut top = [0u8; 54];
        top[0] = 0x20; // bit 429: the first bit truncate drops
        assert!(is_zero(&truncate_429(FieldElement::from_be_bytes(&top))));
    }
}
