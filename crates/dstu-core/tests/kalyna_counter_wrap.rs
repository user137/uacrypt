//! DSTU 7624:2014 (draft) §7.2, §12.3 and §13.3 give CTR, GCM and CCM one counter rule:
//! `L_{l,l/2}(s0 + i) || R_{l,l/2}(s0)` - only the low half of the block counts, the high half
//! stays as `s0 = E_K(S)` left it (`docs/DECISIONS.md` D-282). No annex example has an `s0` whose
//! low half wraps, so these tests choose `s0` and decrypt it to get the IV that leads there. The
//! expected keystream is the clause's formula written out here, not the library's helper.

use dstu_core::hazmat::{kalyna, kalyna_ccm, kalyna_ctr, kalyna_gcm};

const BLOCKS: usize = 5;
/// CCM takes at most 255 bytes, three whole blocks at the widest block length.
const CCM_BLOCKS: usize = 3;

/// `L_{l,l/2}(s0 + i) || R_{l,l/2}(s0)`, blocks read as little-endian integers (§4, §6).
fn clause_counter(s0: &[u8], i: u8) -> Vec<u8> {
    let half = s0.len() / 2;
    let mut out = s0.to_vec();
    let mut carry = u16::from(i);
    for byte in &mut out[..half] {
        let sum = u16::from(*byte) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    out
}

/// Starting values that carry out of the low half, and out of each 64-bit word below it, on the
/// second block.
fn starts(block_len: usize) -> Vec<Vec<u8>> {
    // Miri looks for undefined behaviour, not for values: the longest carry is enough there.
    let first = if cfg!(miri) { block_len / 2 } else { 8 };
    (first..=block_len / 2)
        .step_by(8)
        .map(|full_bytes| {
            let mut s0 = vec![0x5A; block_len];
            s0[..full_bytes].fill(0xFF);
            s0[0] = 0xFE;
            s0
        })
        .collect()
}

macro_rules! counter_wrap_test {
    ($test:ident, $cipher:ident, $ctr:ident, $gcm:ident, $ccm:ident, $key:expr, $block:expr) => {
        mod $test {
            use super::*;

            const KEY: [u8; $key] = [0x3C; $key];

            fn iv_and_keystream(s0: &[u8]) -> ([u8; $block], Vec<u8>) {
                let iv = kalyna::$cipher::decrypt(&KEY, s0.try_into().unwrap());
                let keystream = (1..=u8::try_from(BLOCKS).unwrap())
                    .flat_map(|i| {
                        let counter = clause_counter(s0, i);
                        kalyna::$cipher::encrypt(&KEY, counter.as_slice().try_into().unwrap())
                    })
                    .collect();
                (iv, keystream)
            }

            #[test]
            fn ctr() {
                for s0 in starts($block) {
                    let (iv, keystream) = iv_and_keystream(&s0);
                    let mut buf = [0u8; $block * BLOCKS];
                    kalyna_ctr::$ctr::new(&KEY, &iv).apply_in_place(&mut buf);
                    assert_eq!(buf.as_slice(), keystream, "s0 = {s0:02x?}");
                }
            }

            #[test]
            fn gcm() {
                for s0 in starts($block) {
                    let (iv, keystream) = iv_and_keystream(&s0);
                    let gcm = kalyna_gcm::$gcm::new(&KEY);
                    let plaintext = [0u8; $block * BLOCKS];
                    let mut sealed = plaintext;
                    let tag = gcm.encrypt(&iv, b"", &plaintext, &mut sealed).unwrap();
                    assert_eq!(sealed.as_slice(), keystream, "s0 = {s0:02x?}");
                    let mut opened = [1u8; $block * BLOCKS];
                    gcm.decrypt(&iv, b"", &sealed, &tag, &mut opened).unwrap();
                    assert_eq!(opened, plaintext);
                }
            }

            #[test]
            fn ccm() {
                for s0 in starts($block) {
                    let (iv, keystream) = iv_and_keystream(&s0);
                    let ccm = kalyna_ccm::$ccm::new(&KEY);
                    let mut buf = [0u8; $block * CCM_BLOCKS];
                    let tag = ccm.seal_in_place(&iv, b"", &mut buf).unwrap();
                    assert_eq!(buf.as_slice(), &keystream[..buf.len()], "s0 = {s0:02x?}");
                    ccm.open_in_place(&iv, b"", &mut buf, &tag).unwrap();
                    assert_eq!(buf, [0u8; $block * CCM_BLOCKS]);
                }
            }
        }
    };
}

counter_wrap_test!(
    k128_128,
    Kalyna128_128,
    Kalyna128_128Ctr,
    Kalyna128_128Gcm,
    Kalyna128_128Ccm,
    16,
    16
);
counter_wrap_test!(
    k128_256,
    Kalyna128_256,
    Kalyna128_256Ctr,
    Kalyna128_256Gcm,
    Kalyna128_256Ccm,
    32,
    16
);
counter_wrap_test!(
    k256_256,
    Kalyna256_256,
    Kalyna256_256Ctr,
    Kalyna256_256Gcm,
    Kalyna256_256Ccm,
    32,
    32
);
counter_wrap_test!(
    k256_512,
    Kalyna256_512,
    Kalyna256_512Ctr,
    Kalyna256_512Gcm,
    Kalyna256_512Ccm,
    64,
    32
);
counter_wrap_test!(
    k512_512,
    Kalyna512_512,
    Kalyna512_512Ctr,
    Kalyna512_512Gcm,
    Kalyna512_512Ccm,
    64,
    64
);
