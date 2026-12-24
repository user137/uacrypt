//! `crypto_sign` equivalent (`docs/dstu-crypto-project.md` "Mapping onto the libsodium API",
//! `docs/TASKS.md` T-48) - a libsodium-ergonomics wrapper over `hazmat::dstu4145::signature`. The first
//! module in the high-level layer D-09 planned but never built (`docs/release-readiness.md` step
//! 4) - this session's shape for it: `SigningKey`/`VerifyingKey`/`Signature`, `ed25519-dalek`-style
//! naming (`docs/DECISIONS.md` D-04's addendum cites that crate's convention).
//!
//! # Security level - legacy curve, not for new keys
//!
//! `m=163` gives only about 80 bits of security, below what is considered safe for new keys
//! (`docs/DECISIONS.md` D-185, D-274). Use [`crate::crypto_sign257`] for anything new, and this
//! module only to interoperate with a system that accepts nothing else; `uacrypt` warns whenever
//! it makes or uses an `m=163` key (`docs/TASKS.md` T-332). Both curves depend on the
//! elliptic-curve discrete logarithm problem staying hard: see `docs/SECURITY.md` "Elliptic-curve
//! exposure".
//!
//! Two departures from `hazmat::dstu4145::signature`'s raw API, both documented in `docs/DECISIONS.md`
//! D-46:
//! - **The ephemeral nonce is derived deterministically** from `(d, message)` via
//!   `hazmat::kupyna_kmac` (an RFC-6979-style adaptation, not a literal port - RFC 6979 is
//!   HMAC-specific, `hazmat::kupyna_kmac`'s construction is not HMAC). No RNG dependency anywhere
//!   in this module, unlike Bouncy Castle's `DSTU4145Signer` (which uses `SecureRandom`) - a
//!   deliberate, user-confirmed deviation from the reference, matching Ed25519/libsodium's own
//!   misuse-resistant signing design rather than the DSA-family default of caller-supplied
//!   randomness (whose reuse is a real-world catastrophic key-recovery class: PS3, several Bitcoin
//!   wallet thefts).
//! - **`sign`/`verify` take a raw `message: &[u8]`, not a pre-computed digest** - this module
//!   hashes it internally with Kupyna-256 (`hazmat::kupyna::Kupyna256`), matching libsodium's own
//!   `crypto_sign(message, ...)` ergonomics. `hazmat::dstu4145::signature` itself stays
//!   digest-agnostic (its own doc comment's stated design), unaffected by this choice.
//!
//! **Large/streamed messages (`docs/TASKS.md` T-113): `sign_digest`/`verify_digest`.** DSTU 4145 signs
//! a hash of the message, not a domain-separated multi-part construction (`docs/pseudocode/
//! dstu4145.md` §5.9/§9/§10: `h ← hash_to_field(H(T))`) - so there is no "streaming signer" to
//! build, only a need to let the hash itself be computed incrementally. `sign`/`verify` above
//! still take the whole message and hash it with one `Kupyna256::digest` call, which needs it all
//! in memory at once; `sign_digest`/`verify_digest` instead take an already-computed 32-byte
//! Kupyna-256 digest directly, so a caller with a large or streamed message can hash it themselves
//! via `hazmat::kupyna::Kupyna256Hasher::{new, update, finalize}` (already `no_std`-compatible,
//! bounded memory regardless of message size) and pass the result in. `sign`/`verify` are now thin
//! wrappers over these two.
//!
//! **Keypair generation (`docs/TASKS.md` T-122): [`SigningKey::generate`].** `from_bytes` above only
//! ever *validates* a caller-supplied `d` - until this method existed there was no way to obtain a
//! valid `d` through the public API at all, without reaching into `hazmat` internals
//! (`curve163::order()` isn't part of this module's own surface). `#[cfg(any(feature = "std",
//! feature = "getrandom"))]`-gated (needs `crate::randombytes`, `docs/TASKS.md` T-123/`docs/DECISIONS.md`
//! D-74), matching every other `crypto_*` module's own `Key::generate` convention
//! (`crypto_secretbox`/`crypto_auth`/`crypto_kdf`/`crypto_stream`/`crypto_secretstream`).
//!
//! `VerifyingKey::to_uncompressed_bytes`/`from_uncompressed_bytes` use a plain 42-byte `x || y`
//! encoding, **not** the DSTU 4145 standard's own compressed point encoding (official text
//! §6.9/§6.10, `DSTU4145PointEncoder.java` in Bouncy Castle) - that encoding isn't implemented
//! anywhere in this project yet (`docs/pseudocode/dstu4145.md`'s existing note lists it as future
//! work, unrelated to sign/verify itself). Anyone needing interoperable, spec-compliant public-key
//! serialization must wait for that, tracked separately in `docs/TASKS.md`.
//!
//! # Example
//!
//! A signature proves a message came from whoever holds the signing key and hasn't been altered
//! since - unlike [`crate::crypto_secretbox`], it does not hide the message's contents, only
//! attests to its origin and integrity. Both the success path and a rejected forgery are shown
//! below (`docs/TASKS.md` T-120's own requirement - a signature example that only shows the happy path
//! doesn't demonstrate the primitive actually does what it claims).
//!
//! ```rust
//! use dstu_core::crypto_sign::SigningKey;
//!
//! # if cfg!(miri) { return; } // several Point::scalar_multiply calls - minutes each under Miri's
//! # // interpreter (docs/TASKS.md T-100/T-156/D-113); type-checked normally, just not executed
//! # // there. `cargo test` (not Miri) still runs this doctest for real every push.
//! let signing_key = SigningKey::generate().expect("OS CSPRNG should not fail");
//! let verifying_key = signing_key.verifying_key(); // safe to share/publish
//!
//! let message = b"a message whose origin and integrity matter";
//! let signature = signing_key.sign(message).expect("the message is not empty");
//! assert!(verifying_key.verify(message, &signature));
//!
//! // A different message, or a signature from a different key, must fail to verify.
//! assert!(!verifying_key.verify(b"a different message", &signature));
//! let other_key = SigningKey::generate().expect("OS CSPRNG should not fail");
//! assert!(!other_key.verifying_key().verify(message, &signature));
//! ```

// The module's own impls name its deprecated types (T-334); callers still get the warning.
#![allow(deprecated)]

use crate::hazmat::dstu4145::curve163::Point;
use crate::hazmat::dstu4145::gf2m163::FieldElement;
use crate::hazmat::dstu4145::scalar::Scalar;
use crate::hazmat::dstu4145::signature;
use crate::hazmat::kupyna::Kupyna256;
use crate::hazmat::kupyna_kmac::Kupyna256Kmac;
use zeroize::{Zeroize, Zeroizing};

/// One-byte curve identifier for tagged, self-describing serialization of a
/// [`crate::crypto_sign::VerifyingKey`] or [`crate::crypto_sign257::VerifyingKey`] - lives here
/// (not duplicated in `crypto_sign257`, and not in `uacrypt` or any language binding) so every
/// caller shares the same tag numbering, the D-118 lesson (`crypto_secretstream`'s wire-format
/// validation) already learned once about not letting each binding re-hand-roll a parser
/// (`docs/DECISIONS.md` D-186 Decision 1). Values `3` and above are reserved for the other 8
/// `DSTU4145NamedCurves.java` curve sizes, if any are ever implemented (`docs/TASKS.md` T-199).
///
/// This tags *keys/signatures a caller serializes themselves* (e.g. `uacrypt sign-pubkey`'s output
/// file) - `crypto_sign::VerifyingKey`/`crypto_sign257::VerifyingKey`'s own `to_uncompressed_bytes`
/// stay untagged fixed-width encodings (42/66 bytes), matching how they already worked before this
/// enum existed; a caller that wants a self-describing blob prepends the matching [`CurveId`] byte
/// itself. `uacrypt` used to (0.3.x verifying-key files); since its typed key files (T-256) only
/// `key-import` reads that byte, from such old files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CurveId {
    M163 = 0x01,
    M257 = 0x02,
}

impl CurveId {
    #[must_use]
    pub fn to_byte(self) -> u8 {
        self as u8
    }

    /// Returns `None` for any tag this crate doesn't (yet) implement - the caller decides how to
    /// report that (`docs/DECISIONS.md` D-186 Decision 3's "a named error, not a silent `false`"
    /// applies at whatever layer actually surfaces this to a user, e.g. `uacrypt verify`'s own
    /// message).
    #[must_use]
    pub fn from_byte(tag: u8) -> Option<Self> {
        match tag {
            0x01 => Some(CurveId::M163),
            0x02 => Some(CurveId::M257),
            _ => None,
        }
    }
}

/// Classical security level of this module's curve, in bits: the generic (Pollard rho) estimate,
/// about half the group order's size. Not a post-quantum level and not a guarantee - see
/// `docs/SECURITY.md` "Elliptic-curve exposure" (`docs/TASKS.md` T-334). The same value is exported
/// by `dstu-core-capi` and every binding, so an application can enforce its own minimum.
pub const CLASSICAL_SECURITY_BITS: u32 = 80;

/// Length of a signing key's byte encoding.
pub const PRIVATE_KEY_BYTES: usize = 21;
/// Length of a verifying key's uncompressed byte encoding (`x || y`).
pub const PUBLIC_KEY_BYTES: usize = 42;
/// Length of a signature (`s || r`).
pub const SIGNATURE_BYTES: usize = 42;
/// Length of the digest [`SigningKey::sign_digest`] signs (a Kupyna-256 output).
pub const DIGEST_BYTES: usize = 32;

pub use crate::crypto_sign257::EmptyMessage;

/// A DSTU 4145 signature, `s || r` (21 bytes each, 42 total - `hazmat::dstu4145::signature`'s own
/// byte convention).
#[deprecated(
    since = "0.9.0",
    note = "DSTU 4145 m=163 gives about 80-bit security; use crypto_sign257"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    r: [u8; 21],
    s: [u8; 21],
}

impl Signature {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 42] {
        let mut out = [0u8; 42];
        out[..21].copy_from_slice(&self.s);
        out[21..].copy_from_slice(&self.r);
        out
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; 42]) -> Self {
        let mut r = [0u8; 21];
        let mut s = [0u8; 21];
        s.copy_from_slice(&bytes[..21]);
        r.copy_from_slice(&bytes[21..]);
        Signature { r, s }
    }
}

/// A DSTU 4145 private key. Signing needs no RNG (see the module doc) - only key generation from
/// external entropy is the caller's concern, same posture as `hazmat::kalyna_ccm`'s nonce
/// (`docs/DECISIONS.md` D-40): this module takes `d` as given rather than generating it.
#[deprecated(
    since = "0.9.0",
    note = "DSTU 4145 m=163 gives about 80-bit security; use crypto_sign257"
)]
pub struct SigningKey(Scalar);

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A DSTU 4145 public key `Q = -d*G` (`hazmat::dstu4145::signature`'s module doc / `docs/DECISIONS.md`
/// D-25's follow-up entry on the sign convention).
#[deprecated(
    since = "0.9.0",
    note = "DSTU 4145 m=163 gives about 80-bit security; use crypto_sign257"
)]
#[derive(Clone, Copy)]
pub struct VerifyingKey(Point);

impl SigningKey {
    /// Builds a signing key from a big-endian 21-byte scalar. Returns `None` if `d` is zero or
    /// not less than the curve order `n` - both invalid private keys, rejected here rather than
    /// left to silently misbehave later (`hazmat::dstu4145::scalar::Scalar::from_be_bytes` itself
    /// does not validate, by its own documented convention).
    #[must_use]
    pub fn from_bytes(d: &[u8; 21]) -> Option<Self> {
        // T-242: the borrow-based range check, not a byte-wise `>=` that exits at the first
        // differing byte of the secret `d`.
        Scalar::from_candidate_bytes(d).map(SigningKey)
    }

    /// Generates a fresh signing key from the OS CSPRNG - libsodium's `crypto_sign_keypair()`
    /// equivalent (its public-key half is [`Self::verifying_key`]). `d` is drawn via **rejection
    /// sampling**, uniform over `[1, n)`, never a modulo reduction - `n` is not a power of two, so
    /// `candidate mod n` would bias small residues (`docs/TASKS.md` T-122). `n`'s top byte is `0x04`
    /// (`hazmat::dstu4145::curve163::order`'s own doc comment: `n` is a 163-bit value inside 21
    /// bytes/168 bits), so masking each candidate's top byte down to its low 3 bits (`0x07`) keeps
    /// the rejection rate near 50% instead of over 90% for an unmasked 168-bit draw. The
    /// range/nonzero check itself goes through [`Scalar::from_candidate_bytes`]'s constant-time
    /// comparison, not a branching `>=`, so evaluating one candidate adds no data-dependent-branch
    /// timing signal beyond the draw count every rejection-sampling scheme inherently has.
    ///
    /// # Errors
    ///
    /// Returns [`crate::randombytes::RandomError`] if the OS CSPRNG fails while drawing a
    /// candidate.
    #[cfg(any(feature = "std", feature = "getrandom"))]
    pub fn generate() -> Result<Self, crate::randombytes::RandomError> {
        loop {
            let mut candidate = [0u8; 21];
            crate::randombytes::randombytes_buf(&mut candidate)?;
            candidate[0] &= 0x07;
            let scalar = Scalar::from_candidate_bytes(&candidate);
            candidate.zeroize();
            if let Some(scalar) = scalar {
                return Ok(SigningKey(scalar));
            }
        }
    }

    /// Returns `d`'s big-endian 21-byte encoding, so a generated key can be persisted (e.g.
    /// `uacrypt sign-keygen163`, `docs/TASKS.md` T-124) and later reloaded via [`Self::from_bytes`]. The
    /// returned array is wiped on drop (T-340); a copy made from it is the caller's to wipe.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; 21]> {
        self.0.secret_be_bytes()
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        let g = Point::generator();
        // T-302: the byte copy of `d` is wiped on drop.
        let d_bytes = self.0.secret_be_bytes();
        let q = g.scalar_multiply(&d_bytes).negate();
        VerifyingKey(q)
    }

    /// Signs `message`, hashing it with Kupyna-256 and deriving the ephemeral nonce
    /// deterministically (see the module doc, `docs/DECISIONS.md` D-46). A thin wrapper over
    /// [`Self::sign_digest`] - see that method, and the module doc's T-113 note, for signing a
    /// message too large to hold in memory whole.
    ///
    /// # Errors
    ///
    /// Returns [`EmptyMessage`] if `message` is empty. [`Self::sign_digest`] cannot see that case: a
    /// caller that hashes the message itself checks its length (D-287).
    pub fn sign(&self, message: &[u8]) -> Result<Signature, EmptyMessage> {
        if message.is_empty() {
            return Err(EmptyMessage);
        }
        Ok(self.sign_digest(&Kupyna256::digest(message)))
    }

    /// Signs an already-computed 32-byte Kupyna-256 digest directly - for messages hashed
    /// incrementally via `hazmat::kupyna::Kupyna256Hasher` rather than held whole in memory (see
    /// the module doc's T-113 note). The hazmat-level degenerate rejections (`F_e == 0`, `r == 0`,
    /// `s == 0`, each ~`2^-163`) are retried here with the next nonce-derivation counter rather
    /// than surfaced to the caller - safe to retry because the nonce is re-derived, not reused.
    /// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
    /// does not show it (D-287).
    #[must_use]
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Signature {
        let g = Point::generator();
        let mut counter: u8 = 0;
        loop {
            let mut e = derive_nonce(&self.0, digest, counter);
            let signed = signature::sign(digest, &self.0, &e, g);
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
    pub fn to_uncompressed_bytes(&self) -> [u8; 42] {
        let mut out = [0u8; 42];
        match self.0 {
            Point::Affine(x, y) => {
                out[..21].copy_from_slice(&x.to_be_bytes());
                out[21..].copy_from_slice(&y.to_be_bytes());
            }
            Point::Infinity => {} // never produced by verifying_key() for a valid SigningKey
        }
        out
    }

    #[must_use]
    pub fn from_uncompressed_bytes(bytes: &[u8; 42]) -> Self {
        let x = FieldElement::from_be_bytes(&bytes[..21]);
        let y = FieldElement::from_be_bytes(&bytes[21..]);
        VerifyingKey(Point::Affine(x, y))
    }

    /// A thin wrapper over [`Self::verify_digest`] - see that method, and the module doc's T-113
    /// note, for verifying a message too large to hold in memory whole.
    /// An empty message never verifies (DSTU 4145 §13 step 6).
    #[must_use]
    pub fn verify(&self, message: &[u8], sig: &Signature) -> bool {
        !message.is_empty() && self.verify_digest(&Kupyna256::digest(message), sig)
    }

    /// Verifies against an already-computed 32-byte Kupyna-256 digest directly - for messages
    /// hashed incrementally via `hazmat::kupyna::Kupyna256Hasher` rather than held whole in memory
    /// (see the module doc's T-113 note).
    /// A digest does not show that the message was empty, which DSTU 4145 excludes: check
    /// that first (D-287).
    #[must_use]
    pub fn verify_digest(&self, digest: &[u8; 32], sig: &Signature) -> bool {
        let g = Point::generator();
        signature::verify(digest, &sig.r, &sig.s, self.0, g)
    }
}

/// Deterministic ephemeral-nonce derivation (`docs/DECISIONS.md` D-46): `e = reduce_mod_n(KMAC(key =
/// zero-padded d, message = hash || counter))`, retried with an incremented `counter` on the
/// ~`2^-163`-probability chance of a zero result or a hazmat-level degenerate rejection. `d`'s
/// 21-byte big-endian value is left-padded with zeros to `Kupyna256Kmac`'s required 32-byte key
/// length (`hazmat::kupyna_kmac`'s key length must equal its `mac_len`) - an embedding, not a
/// truncation, so no information about `d` is lost.
fn derive_nonce(d: &Scalar, hash: &[u8; 32], counter: u8) -> Scalar {
    let mut key = [0u8; 32];
    let d_bytes = d.secret_be_bytes();
    key[11..].copy_from_slice(&d_bytes[..]);
    let mut message = [0u8; 33];
    message[..32].copy_from_slice(hash);
    message[32] = counter;

    let Ok(mut mac) = Kupyna256Kmac::mac(&key, &message) else {
        unreachable!("key is always exactly 32 bytes, Kupyna256Kmac's required length")
    };
    key.zeroize();
    let nonce = Scalar::reduce_wide_bytes(&mac);
    // T-242: the KMAC output is the nonce's whole source.
    mac.zeroize();
    nonce
}
