//! T-340: secret-key bytes leave the library in a `Zeroizing`, and `zeroize()` clears every type the
//! curve code wraps in one. That memory is really overwritten when the value drops cannot be seen
//! from safe Rust, so it is not tested here (D-237, D-281).

use dstu_core::hazmat::dstu4145::{
    gf2m163, gf2m257, gf2m431, scalar::Scalar, scalar257::Scalar as Scalar257,
    scalar431::Scalar as Scalar431,
};
use dstu_core::hazmat::dstu9041::{fp256, fp384, fp512};
use dstu_core::{
    crypto_box, crypto_box384, crypto_box512, crypto_sign257, crypto_sign431, Zeroizing,
};
use zeroize::Zeroize;

/// `$key` is `$n` bytes of a valid scalar; the binding's type is the check, the bytes the round trip.
macro_rules! returns_zeroizing {
    ($(#[$attr:meta])* $name:ident, $key:ty, $n:literal) => {
        #[test]
        $(#[$attr])*
        fn $name() {
            let mut bytes = [0u8; $n];
            bytes[$n - 1] = 7;
            let key = <$key>::from_bytes(&bytes).expect("7 is a valid scalar");
            let out: Zeroizing<[u8; $n]> = key.to_bytes();
            assert_eq!(*out, bytes);
        }
    };
}

mod sign163 {
    #![allow(deprecated)]
    use super::Zeroizing;
    use dstu_core::crypto_sign;
    returns_zeroizing!(secret_bytes, crypto_sign::SigningKey, 21);
}
returns_zeroizing!(sign257_secret_bytes, crypto_sign257::SigningKey, 33);
returns_zeroizing!(sign431_secret_bytes, crypto_sign431::SigningKey, 54);
returns_zeroizing!(
    #[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
    box256_secret_bytes,
    crypto_box::SecretKey,
    32
);
returns_zeroizing!(
    #[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
    box384_secret_bytes,
    crypto_box384::SecretKey,
    48
);
returns_zeroizing!(
    #[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
    box512_secret_bytes,
    crypto_box512::SecretKey,
    64
);

#[test]
fn zeroize_clears_scalars() {
    let (mut a, mut b, mut c) = (
        Scalar::from_be_bytes(&[0x5a; 20]),
        Scalar257::from_be_bytes(&[0x5a; 32]),
        Scalar431::from_be_bytes(&[0x5a; 53]),
    );
    a.zeroize();
    b.zeroize();
    c.zeroize();
    assert_eq!(a.to_be_bytes(), [0; 21]);
    assert_eq!(b.to_be_bytes(), [0; 33]);
    assert_eq!(c.to_be_bytes(), [0; 54]);
}

/// The value fills every limb, so a `zeroize` that clears only the first one fails.
macro_rules! field_clears {
    ($name:ident, $field:ident, $n:literal) => {
        #[test]
        fn $name() {
            let mut value = $field::FieldElement::from_be_bytes(&[0x5a; $n]);
            assert_eq!(value.to_be_bytes()[1..], [0x5a; $n][1..]);
            value.zeroize();
            assert_eq!(value, $field::FieldElement::ZERO);
        }
    };
}
field_clears!(zeroize_clears_gf2m163, gf2m163, 21);
field_clears!(zeroize_clears_gf2m257, gf2m257, 33);
field_clears!(zeroize_clears_gf2m431, gf2m431, 54);
field_clears!(zeroize_clears_fp256, fp256, 32);
field_clears!(zeroize_clears_fp384, fp384, 48);
field_clears!(zeroize_clears_fp512, fp512, 64);
