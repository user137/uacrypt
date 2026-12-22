#![no_main]

use dstu_core::hazmat::dstu9041::{
    curve256, curve384, curve512, encryption, encryption384, encryption512,
};
use libfuzzer_sys::fuzz_target;

// T-225: clause 12's `decrypt` parses the KEM ciphertext (`R'`, `t`) from outside and must never
// panic for any ciphertext and private key - an invalid scalar, a point not on the curve or of
// the wrong order, or a bad `t` is a typed `DecryptError` (the two T-177 findings). `data[0]`
// picks the curve, so a slow 512-bit run does not starve the other two.
//
// First arm: a fuzz-chosen message of any bit length, sealed to a fixed key under a fuzz-chosen
// one-time key, comes back from `decrypt`, unless `encrypt` refuses it (T-353).
macro_rules! fuzz_curve {
    ($rest:expr, $module:ident, $curve:ident, $ct_len:expr, $key_len:literal) => {{
        if $rest.len() >= $key_len + 2 {
            let (epsilon, tail) = $rest.split_at($key_len);
            let mut message = tail[1..].to_vec();
            let cut = usize::from(tail[0] % 8);
            message.truncate(1 + usize::from(tail[0] / 8));
            message[0] &= 0xFF >> cut;
            let bits = 8 * message.len() - cut;
            let mut e = [0u8; $key_len];
            e[$key_len - 1] = 7;
            let q = $curve::base_point().scalar_multiply(&e);
            let epsilon = epsilon.try_into().expect("epsilon slice");
            if let Ok(sealed) = $module::encrypt(&message, bits, q, epsilon) {
                let (m_tilde, length) = $module::decrypt(&sealed, &e).expect("own ciphertext");
                assert_eq!(length, bits);
                let (zeros, tail) = m_tilde.split_at(m_tilde.len() - message.len());
                assert!(zeros.iter().all(|&b| b == 0));
                assert_eq!(tail, message);
            }
        }

        if $rest.len() >= $ct_len + $key_len {
            let (ciphertext, rest) = $rest.split_at($ct_len);
            let _ = $module::decrypt(
                ciphertext.try_into().expect("ciphertext slice"),
                rest[..$key_len].try_into().expect("key slice"),
            );
        }
    }};
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => fuzz_curve!(rest, encryption, curve256, 128, 32),
        1 => fuzz_curve!(
            rest,
            encryption384,
            curve384,
            encryption384::CIPHERTEXT_BYTES,
            48
        ),
        _ => fuzz_curve!(rest, encryption512, curve512, 256, 64),
    }
});
