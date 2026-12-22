//! Smoke test for `dstu_core::crypto_generichash` (`docs/TASKS.md` T-105, `docs/DECISIONS.md` D-66) - a bare
//! re-export of `hazmat::kupyna`, already official-vector-tested under its own path
//! (`tests/kupyna.rs`). Nothing new to verify behaviorally (see the module doc); this only proves
//! the re-export path itself is wired correctly.

use dstu_core::crypto_generichash::{
    Kupyna256, Kupyna256Hasher, Kupyna384, Kupyna384Hasher, Kupyna512, HASH384_BYTES,
};
use dstu_core::hazmat::kupyna;

#[test]
fn reexported_digest_matches_hazmat() {
    let message = b"crypto_generichash re-export smoke test";
    assert_eq!(
        Kupyna256::digest(message),
        kupyna::Kupyna256::digest(message)
    );
    assert_eq!(
        Kupyna512::digest(message),
        kupyna::Kupyna512::digest(message)
    );
}

#[test]
fn reexported_hasher_matches_hazmat() {
    let mut streaming = Kupyna256Hasher::new();
    streaming.update(b"part one ");
    streaming.update(b"part two");
    assert_eq!(
        streaming.finalize(),
        kupyna::Kupyna256::digest(b"part one part two")
    );
}

/// T-339: Kupyna-384 is re-exported for `crypto_sign431`'s digest; the DSTU 7564 annex example
/// (`tests/vectors/kupyna/kupyna-384.json`, N=760: bytes 0x00..0x5E).
#[test]
fn reexported_kupyna384_matches_the_annex_example() {
    let message: Vec<u8> = (0u8..=0x5E).collect();
    let expected = "d9021692d84e5175735654846ba751e6d0ed0fac36dfbc0841287dcb0b5584c75016c3decc2a6e47c50b2f3811e351b8";
    let digest = Kupyna384::digest(&message);
    assert_eq!(digest.len(), HASH384_BYTES);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, expected);

    let mut streaming = Kupyna384Hasher::new();
    streaming.update(&message[..40]);
    streaming.update(&message[40..]);
    assert_eq!(streaming.finalize(), digest);
}
