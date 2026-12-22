//! Kupyna-based KMAC - DSTU 7564:2014's own MAC mode (`crypto_auth`/`crypto_onetimeauth`
//! equivalent, `docs/dstu-crypto-project.md` "Mapping onto the libsodium API").
//!
//! **Confirmed against DSTU 7564:2014 (draft edition) annex В** (T-234): its
//! `phi(M, K) = H(Pad(K) || Pad(M) || ~K)` is this construction, and its В.5 examples are this
//! module's vectors. Before that, `docs/papers/Kupyna.pdf` only said the mode exists. Ported from
//! two independent reference implementations: `oracles/uapki/library/uapkic/src/dstu7564.c`
//! (`dstu7564_init_kmac`/`dstu7564_update_kmac`/`dstu7564_final_kmac`, whose own comment states
//! the construction directly - `HMAC(M,K) = H(PAD(K) || PAD(M) || (~K))`) and
//! `oracles/bouncycastle-java/.../macs/DSTU7564Mac.java` (an independent Java implementation, not
//! a port of the C above). Both implementations' self-test vectors agree byte-for-byte across all
//! three MAC sizes - see `crates/dstu-core/tests/vectors/kupyna-kmac/*.json` and `docs/DECISIONS.md`
//! D-44 for why this is stronger evidence than Strumok's or Kalyna-CCM's equivalent caveats.
//! Full construction cited step-by-step in `docs/pseudocode/kupyna-kmac.md`.

use super::kupyna::{kupyna_padding, KupynaCore};

/// A byte count in bits, for Kupyna's 96-bit length field (T-283). In u128: a `usize` is at most
/// 64 bits on every Rust target, so the multiply cannot overflow.
fn bits(bytes: usize) -> u128 {
    (bytes as u128) * 8
}
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmacError {
    /// Both oracles' test data uses `key.len() == mac_len` in every case, and UAPKI's C source
    /// hard-enforces it (`CHECK_PARAM(key_buf_len == mac_len)`) - matched here rather than
    /// building Bouncy Castle's more permissive (but untested-by-any-vector) arbitrary-key-length
    /// path. See `docs/pseudocode/kupyna-kmac.md`.
    WrongKeyLength,
    TagMismatch,
}

/// Shared construction for all three MAC sizes - see `docs/pseudocode/kupyna-kmac.md` for the
/// algorithm and citations.
fn kmac_generic(
    key: &[u8],
    message: &[u8],
    columns: usize,
    rounds: usize,
    last_row_shift: usize,
    output_bytes: usize,
) -> Result<[u8; 64], KmacError> {
    if key.len() != output_bytes {
        return Err(KmacError::WrongKeyLength);
    }

    let mut core = KupynaCore::new(columns, rounds, last_row_shift);
    let block_bytes = core.block_bytes();

    // PAD(K): always exactly one block for all three MAC sizes (key.len() + 13 <= block_bytes
    // holds for 32+13<=64, 48+13<=128, 64+13<=128 - not a coincidence, the same margin the
    // official vectors themselves rely on).
    // T-242/T-302: the padded copy of the key is wiped as soon as it is absorbed.
    let (padded_key, padded_key_len) = kupyna_padding(key, bits(key.len()), block_bytes);
    core.update(&padded_key[..padded_key_len]);

    // M, raw - contributes to `core`'s own running `total_len` normally, same as any other
    // streamed message.
    core.update(message);

    // PAD(M)'s padding suffix, using M's *own* byte length (not `key.len() + message.len()`) as
    // the length field - `message.len()`'s tail may already be sitting in `core`'s internal
    // buffer from the `update(message)` call above, so only the *new* suffix bytes (from the
    // already-buffered length onward) are fed in, or `update` would double-count them.
    let (pad_m, pad_m_len) = kupyna_padding(core.buffered(), bits(message.len()), block_bytes);
    let already_buffered = core.buffered().len();
    core.update(&pad_m[already_buffered..pad_m_len]);

    // ~K, raw - the outermost `finalize` below applies the *true* total-length padding over
    // everything fed to `core` so far (PAD(K)'s one block + M + PAD(M)'s suffix + ~K), exactly
    // matching both oracles' final `doFinal`/`dstu7564_final_kmac` step.
    let mut inverted_key = [0u8; 64];
    for (dst, &src) in inverted_key[..key.len()].iter_mut().zip(key) {
        *dst = !src;
    }
    core.update(&inverted_key[..key.len()]);
    inverted_key.zeroize();

    Ok(core.finalize(output_bytes))
}

macro_rules! kmac_variant {
    ($name:ident, $columns:literal, $rounds:literal, $last_row_shift:literal, $mac_len:literal) => {
        pub struct $name;

        impl $name {
            /// Computes the MAC of `message` under `key` (`key` must be exactly `$mac_len` bytes).
            ///
            /// # Errors
            ///
            /// Returns `Err(KmacError::WrongKeyLength)` if `key.len() != $mac_len`.
            pub fn mac(key: &[u8], message: &[u8]) -> Result<[u8; $mac_len], KmacError> {
                let full = zeroize::Zeroizing::new(kmac_generic(
                    key,
                    message,
                    $columns,
                    $rounds,
                    $last_row_shift,
                    $mac_len,
                )?);
                let mut out = [0u8; $mac_len];
                out.copy_from_slice(&full[..$mac_len]);
                Ok(out)
            }

            /// Recomputes the MAC and compares it against `expected` in constant time
            /// (`subtle::ConstantTimeEq`, per `docs/SECURITY.md`'s hard constraint on secret
            /// comparisons - a MAC verification is exactly this category).
            ///
            /// # Errors
            ///
            /// Returns `Err(KmacError::WrongKeyLength)` if `key.len() != $mac_len`, or
            /// `Err(KmacError::TagMismatch)` if the recomputed MAC doesn't match `expected`.
            pub fn verify(
                key: &[u8],
                message: &[u8],
                expected: &[u8; $mac_len],
            ) -> Result<(), KmacError> {
                let mac = Self::mac(key, message)?;
                if mac.ct_eq(expected).into() {
                    Ok(())
                } else {
                    Err(KmacError::TagMismatch)
                }
            }
        }
    };
}

kmac_variant!(Kupyna256Kmac, 8, 10, 7, 32);
kmac_variant!(Kupyna384Kmac, 16, 14, 11, 48);
kmac_variant!(Kupyna512Kmac, 16, 14, 11, 64);

#[cfg(test)]
mod tests {
    use super::{Kupyna256Kmac, Kupyna384Kmac, Kupyna512Kmac};
    use crate::hazmat::kupyna::{
        padded_by_the_formula, padding_test_lengths, Kupyna256, Kupyna384, Kupyna512,
    };

    /// Annex В.4: `phi(M, K) = H(Pad(K) || Pad(M) || ~K)`. `В.5` has one message per size; here the
    /// message ends at every place in a block (T-352).
    #[test]
    fn mac_of_every_length_is_the_hash_of_the_three_parts() {
        let message: Vec<u8> = (0..300u32).map(|i| (i * 29 + 7).to_le_bytes()[0]).collect();
        let key: Vec<u8> = (0..64u8).map(|i| i * 3 + 1).collect();
        for len in padding_test_lengths() {
            let m = &message[..len];
            let input = |key: &[u8], block_bytes: usize| {
                let mut input = padded_by_the_formula(key, block_bytes);
                input.extend(padded_by_the_formula(m, block_bytes));
                input.extend(key.iter().map(|b| !b));
                input
            };
            assert_eq!(
                Kupyna256Kmac::mac(&key[..32], m).expect("32-byte key"),
                Kupyna256::digest(&input(&key[..32], 64)),
                "256, {len} bytes"
            );
            assert_eq!(
                Kupyna384Kmac::mac(&key[..48], m).expect("48-byte key"),
                Kupyna384::digest(&input(&key[..48], 128)),
                "384, {len} bytes"
            );
            assert_eq!(
                Kupyna512Kmac::mac(&key, m).expect("64-byte key"),
                Kupyna512::digest(&input(&key, 128)),
                "512, {len} bytes"
            );
        }
    }
}
