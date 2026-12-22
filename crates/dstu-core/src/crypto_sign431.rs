//! `crypto_sign` equivalent for DSTU 4145's `m=431` curve - an additive sibling of
//! [`crate::crypto_sign257`] with the same shape (`SigningKey`/`VerifyingKey`/`Signature`,
//! deterministic nonce, `sign`/`sign_digest`/`verify`/`verify_digest`), built on
//! `hazmat::dstu4145::{gf2m431, curve431, scalar431, signature431}`. `docs/TASKS.md` T-338,
//! `docs/DECISIONS.md` D-280.
//!
//! # Security level
//!
//! The curve alone gives about 215 bits against the best known generic attack; the signature is
//! bounded by its 384-bit Kupyna-384 digest to about 192 bits ([`CLASSICAL_SECURITY_BITS`]) - the
//! level of P-384 with SHA-384. Like every elliptic-curve scheme it depends on the discrete
//! logarithm problem staying hard: see `docs/SECURITY.md` "Elliptic-curve exposure". `m=257`
//! is the curve Ukrainian qualified signatures use; neither module reads or makes one of those
//! (see [`crate::crypto_sign257`]).
//!
//! The digest is Kupyna-384, not `crypto_sign257`'s Kupyna-256: a 256-bit digest would cap any
//! signature over it at about 128 bits by collisions, whatever the curve. 384 bits is below the
//! field's 431, so `signature431::hash_to_field` keeps the digest whole. The nonce comes from
//! `Kupyna512Kmac` (64-byte key and output) reduced mod the 430-bit `n`, for the same margin
//! reason `crypto_sign257` widened to `Kupyna384Kmac`.
//!
//! # Example
//!
//! ```rust
//! use dstu_core::crypto_sign431::SigningKey;
//!
//! # if cfg!(miri) { return; } // scalar_multiply calls - minutes each under Miri's interpreter
//! let signing_key = SigningKey::generate().expect("OS CSPRNG should not fail");
//! let verifying_key = signing_key.verifying_key();
//!
//! let message = b"a message whose origin and integrity matter";
//! let signature = signing_key.sign(message).expect("the message is not empty");
//! assert!(verifying_key.verify(message, &signature));
//! assert!(!verifying_key.verify(b"a different message", &signature));
//! ```

use crate::hazmat::dstu4145::curve431::Point;
use crate::hazmat::dstu4145::gf2m431::FieldElement;
use crate::hazmat::dstu4145::scalar431::Scalar;
use crate::hazmat::dstu4145::signature431;
use crate::hazmat::kupyna::Kupyna384;
use crate::hazmat::kupyna_kmac::Kupyna512Kmac;
use zeroize::{Zeroize, Zeroizing};

/// Classical security level of a signature here, in bits: bounded by the 384-bit digest's
/// collision resistance (the curve alone gives about 215). Not a post-quantum level and not a
/// guarantee - see `docs/SECURITY.md` "Elliptic-curve exposure". Exported by `dstu-core-capi` and
/// every binding too.
pub const CLASSICAL_SECURITY_BITS: u32 = 192;

/// Length of a signing key's byte encoding.
pub const PRIVATE_KEY_BYTES: usize = 54;
/// Length of a verifying key's uncompressed byte encoding (`x || y`).
pub const PUBLIC_KEY_BYTES: usize = 108;
/// Length of a signature (`s || r`).
pub const SIGNATURE_BYTES: usize = 108;
/// Length of the digest [`SigningKey::sign_digest`] signs (a Kupyna-384 output).
pub const DIGEST_BYTES: usize = 48;

pub use crate::crypto_sign257::EmptyMessage;

/// A DSTU 4145 `m=431` signature, `s || r` (54 bytes each, 108 total).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    r: [u8; 54],
    s: [u8; 54],
}

impl Signature {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIGNATURE_BYTES] {
        let mut out = [0u8; SIGNATURE_BYTES];
        out[..54].copy_from_slice(&self.s);
        out[54..].copy_from_slice(&self.r);
        out
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; SIGNATURE_BYTES]) -> Self {
        let mut r = [0u8; 54];
        let mut s = [0u8; 54];
        s.copy_from_slice(&bytes[..54]);
        r.copy_from_slice(&bytes[54..]);
        Signature { r, s }
    }
}

/// A DSTU 4145 `m=431` private key. Signing needs no RNG: the nonce is derived deterministically.
pub struct SigningKey(Scalar);

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A DSTU 4145 `m=431` public key `Q = -d*G` (the `crypto_sign` convention).
#[derive(Clone, Copy)]
pub struct VerifyingKey(Point);

impl SigningKey {
    /// Builds a signing key from a big-endian 54-byte scalar. `None` if `d` is zero or not less
    /// than the curve order `n`.
    #[must_use]
    pub fn from_bytes(d: &[u8; PRIVATE_KEY_BYTES]) -> Option<Self> {
        // T-242: the borrow-based range check, not a byte-wise `>=` over the secret `d`.
        Scalar::from_candidate_bytes(d).map(SigningKey)
    }

    /// Generates a fresh signing key from the OS CSPRNG by rejection sampling (T-122). `n` is 430
    /// bits long and just below `2^430`, so masking the top byte to `0x3F` leaves a uniform
    /// 430-bit draw that almost always lands below `n`; no bit below the top is masked (T-239).
    ///
    /// # Errors
    ///
    /// Returns [`crate::randombytes::RandomError`] if the OS CSPRNG fails.
    #[cfg(any(feature = "std", feature = "getrandom"))]
    pub fn generate() -> Result<Self, crate::randombytes::RandomError> {
        loop {
            let mut candidate = [0u8; PRIVATE_KEY_BYTES];
            crate::randombytes::randombytes_buf(&mut candidate)?;
            candidate[0] &= 0x3F;
            let scalar = Scalar::from_candidate_bytes(&candidate);
            candidate.zeroize();
            if let Some(scalar) = scalar {
                return Ok(SigningKey(scalar));
            }
        }
    }

    /// `d`'s big-endian 54-byte encoding, wiped on drop like
    /// `crypto_sign::SigningKey::to_bytes`.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; PRIVATE_KEY_BYTES]> {
        self.0.secret_be_bytes()
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        // T-302: the byte copy of `d` is wiped on drop.
        let d_bytes = self.0.secret_be_bytes();
        VerifyingKey(Point::generator().scalar_multiply(&d_bytes).negate())
    }

    /// Signs `message` (hashed with Kupyna-384).
    ///
    /// # Errors
    ///
    /// Returns [`EmptyMessage`] if `message` is empty. [`Self::sign_digest`] cannot see that case: a
    /// caller that hashes the message itself checks its length (D-287).
    pub fn sign(&self, message: &[u8]) -> Result<Signature, EmptyMessage> {
        if message.is_empty() {
            return Err(EmptyMessage);
        }
        Ok(self.sign_digest(&Kupyna384::digest(message)))
    }

    /// Signs an already-computed 48-byte Kupyna-384 digest, for a message hashed in a stream.
    /// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
    /// does not show it (D-287).
    #[must_use]
    pub fn sign_digest(&self, digest: &[u8; DIGEST_BYTES]) -> Signature {
        let g = Point::generator();
        let mut counter: u8 = 0;
        loop {
            let mut e = derive_nonce(&self.0, digest, counter);
            let signed = signature431::sign(digest, &self.0, &e, g);
            // T-302: the nonce plus one signature gives `d`.
            e.zeroize();
            if let Some((r, s)) = signed {
                return Signature { r, s };
            }
            counter = counter.wrapping_add(1);
        }
    }
}

impl VerifyingKey {
    #[must_use]
    pub fn to_uncompressed_bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
        let mut out = [0u8; PUBLIC_KEY_BYTES];
        if let Point::Affine(x, y) = self.0 {
            out[..54].copy_from_slice(&x.to_be_bytes());
            out[54..].copy_from_slice(&y.to_be_bytes());
        }
        out
    }

    /// Decodes `x || y`. Not validated here: [`Self::verify_digest`] rejects a point off the
    /// curve or outside the prime-order subgroup.
    #[must_use]
    pub fn from_uncompressed_bytes(bytes: &[u8; PUBLIC_KEY_BYTES]) -> Self {
        let x = FieldElement::from_be_bytes(&bytes[..54]);
        let y = FieldElement::from_be_bytes(&bytes[54..]);
        VerifyingKey(Point::Affine(x, y))
    }

    /// Verifies `sig` over `message` (hashed with Kupyna-384).
    /// An empty message never verifies (DSTU 4145 §13 step 6).
    #[must_use]
    pub fn verify(&self, message: &[u8], sig: &Signature) -> bool {
        !message.is_empty() && self.verify_digest(&Kupyna384::digest(message), sig)
    }

    /// Verifies `sig` over a 48-byte Kupyna-384 digest, with full public-key validation.
    /// A digest does not show that the message was empty, which DSTU 4145 excludes: check
    /// that first (D-287).
    #[must_use]
    pub fn verify_digest(&self, digest: &[u8; DIGEST_BYTES], sig: &Signature) -> bool {
        signature431::verify(digest, &sig.r, &sig.s, self.0, Point::generator())
    }
}

/// Deterministic nonce: `Kupyna512Kmac` keyed by `d` (54 bytes, left-padded to the 64-byte key)
/// over `digest || counter`, reduced mod `n`.
fn derive_nonce(d: &Scalar, digest: &[u8; DIGEST_BYTES], counter: u8) -> Scalar {
    let mut key = [0u8; 64];
    let d_bytes = d.secret_be_bytes();
    key[10..].copy_from_slice(&d_bytes[..]);
    let mut message = [0u8; DIGEST_BYTES + 1];
    message[..DIGEST_BYTES].copy_from_slice(digest);
    message[DIGEST_BYTES] = counter;

    let Ok(mut mac) = Kupyna512Kmac::mac(&key, &message) else {
        unreachable!("key is always exactly 64 bytes, Kupyna512Kmac's required length")
    };
    key.zeroize();
    let nonce = Scalar::reduce_wide_bytes(&mac);
    // T-242: the KMAC output is the nonce's whole source.
    mac.zeroize();
    nonce
}
