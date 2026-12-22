//! `crypto_box` equivalent (`docs/dstu-crypto-project.md` "Mapping onto the libsodium API",
//! `docs/TASKS.md` T-178) - public-key encryption over `hazmat::dstu9041` (`l(p)=256`, E256/1
//! only, T-177).
//!
//! New code should use [`crate::crypto_box384`]: the same API on a curve with about 192-bit
//! security, and the default of `uacrypt box-keygen`.
//!
//! # Security level
//!
//! `l(p)=256` gives about 128 bits of security against the best known generic attack. It depends on the elliptic-curve discrete logarithm problem staying hard. See
//! `docs/SECURITY.md` "Elliptic-curve exposure" (`docs/TASKS.md` T-333): nothing here is known
//! to be broken, but a break of that problem would let an attacker who stored a ciphertext open it later, however long ago it was sealed.
//!
//! # Hybrid via KDF - why, not just "how"
//!
//! `hazmat::dstu9041`'s `l(p)=256` variant caps a single ciphertext's payload at `L_MAX_P` = 200
//! bits (25 bytes, Table 1) - far below this project's existing 32-byte symmetric keys
//! (`crypto_secretbox::SecretKey`, `crypto_secretstream::Key`). This is not a defect: every
//! asymmetric-encryption standard of this shape (RSA-OAEP, ECIES, RSA-KEM) is a **KEM**, meant to
//! wrap a short secret, not to encrypt bulk data directly - OpenSSL's own `EVP_Seal*`/`EVP_Open*`
//! ("digital envelope") and libsodium's `crypto_box_seal` both follow exactly this shape: the
//! asymmetric step only ever establishes key material, a symmetric cipher does the actual work.
//! `seal` draws a fresh random 25-byte (200-bit, `L_MAX_P` exactly) seed, wraps it to the
//! recipient with `hazmat::dstu9041::encryption::encrypt`, then derives a 32-byte
//! `crypto_secretstream::Key` as `Kupyna256Kmac(key = seed, message = b"cryptbox" || version ||
//! kem_ciphertext || recipient_public_key)` (embedding the 25-byte seed into the low-order bytes
//! of a zero-padded 32-byte buffer - `crypto_sign::derive_nonce`'s own "an embedding, not a
//! truncation, no information lost" precedent). Binding the KEM ciphertext and the recipient key
//! into the derivation follows RFC 9180 §4.1's DHKEM `kem_context = concat(enc, pkRm)` (T-248,
//! `docs/DECISIONS.md` D-201); before 0.4.0 the key came from the seed alone.
//! `crypto_secretstream` then encrypts the actual message, of any length, as a D-208 stream file
//! (T-265): [`seal_stream`]/[`open_stream`] hand out the stream-file codec's
//! [`FileEncryptor`]/[`FileDecryptor`], so a message never has to fit in memory; [`seal`]/[`open`]
//! are the same format in one call.
//!
//! Wire format (version 3, D-239): `version (1 byte, 3) || dstu9041_ciphertext (128 bytes) ||
//! <stream file: version (2) || header (32) || records>`, each record `tag (1) || length (u32 LE)
//! || ciphertext || tag (16)` over at most 8192 plaintext bytes - the same container shape as
//! `uacrypt`'s passphrase files (D-219). The version byte (T-232/D-202) makes a blob from another
//! format fail with [`OpenError::UnsupportedVersion`] rather than an unexplained authentication
//! failure; it is also bound into the stream key. Since 0.8.0 (T-310) nothing reads the one-chunk
//! version 2 of 0.4-0.6: it is an unsupported version; dstu-core 0.7.x's `open_v2_legacy`
//! (or uacrypt 0.7.x's `box-open`) still reads one, for re-sealing as version 3.
//!
//! # `PublicKey` is 32 bytes - the curve point's `x`-coordinate only
//!
//! Not `x || y` (64 bytes). This is safe by an explicit group-theory argument, not an assumption:
//! this curve's negation is `-(x,y) = (x,-y)` (the swapped-Edwards form, `docs/pseudocode/
//! dstu9041.md`), so `x` never distinguishes a point `Q` from its negation `-Q`, and `x_T = x_{-T}`
//! holds for any point `T` on this curve. Since `k*(-Q) = -(k*Q)` for any scalar `k`, the two
//! possible reconstructions of `Q` from just `x_Q` give the *same* `kappa = x_{epsilon*Q}` on
//! `seal`'s own encrypt step, regardless of which square-root branch
//! [`crate::hazmat::dstu9041::curve256::point_from_x`] happens to return - see that function's own
//! doc comment, and `tests/dstu9041_curve.rs`'s `point_from_x_gives_same_kappa_regardless_of_sqrt_branch`
//! for the arithmetic proof. `PublicKey::from_bytes` runs the exact same reconstruction gauntlet
//! `hazmat::dstu9041::encryption::decrypt` already runs (reject `x in {0,1,p-1}`, reject
//! `x^2=a*d^-1`, `euler_criterion` before `sqrt`, subgroup check) via that shared helper - not a
//! second, independently-maintained copy of a security-critical check.
//!
//! # Error collapsing
//!
//! [`OpenError`] deliberately does not distinguish a KEM failure from a secretstream tag failure
//! from a recovered-but-wrong-length seed - same padding-oracle-avoidance posture as
//! `hazmat::dstu9041::encryption::DecryptError` (D-56/D-63 precedent). Only [`OpenError::Truncated`]
//! (a public wire-length check, no secret-dependent data involved) and
//! [`OpenError::UnsupportedVersion`] (a public version byte, checked before any secret is used)
//! stay separate variants.
//!
//! # Provenance
//!
//! This composite construction (KEM + KDF + secretstream) is not itself DSTU-specified - like
//! `crypto_secretstream` (D-68), there is no vector oracle for it, ever; verified by
//! property/tamper/misuse tests only. `hazmat::dstu9041::encryption` itself remains verified
//! against the standard's own worked example (T-177).
//!
//! # Example
//!
//! ```rust
//! use dstu_core::crypto_box::{seal, open, SecretKey};
//!
//! # if cfg!(miri) { return; } // several 256-iteration curve256::Point::scalar_multiply calls
//! # // (keygen, KEM encrypt/decrypt) - minutes each under Miri's interpreter, same reasoning as
//! # // crypto_sign's own doctest guard; type-checked normally, just not executed there.
//! let secret = SecretKey::generate().expect("OS CSPRNG should not fail");
//! let public = secret.public_key(); // safe to share/publish
//!
//! let sealed = seal(b"a message for the public key's holder only", &public)
//!     .expect("OS CSPRNG should not fail");
//! let opened = open(&sealed, &secret).expect("authentic ciphertext under the matching key");
//! assert_eq!(opened, b"a message for the public key's holder only");
//!
//! // Tampering with the sealed blob (KEM prefix, header, ciphertext, or tag) is detected.
//! let mut tampered = sealed.clone();
//! let last = tampered.len() - 1;
//! tampered[last] ^= 1;
//! assert!(open(&tampered, &secret).is_err());
//! ```

use crate::crypto_secretstream::{
    open_all, seal_all, FileDecryptor, FileEncryptor, FileError, Key, CHUNK_BYTES,
    FILE_PREFIX_BYTES, RECORD_OVERHEAD_BYTES,
};
use crate::hazmat::dstu9041::curve256::{base_point, is_valid_scalar, point_from_x, Point};
use crate::hazmat::dstu9041::encryption::{
    decrypt as dstu9041_decrypt, encrypt as dstu9041_encrypt,
};
use crate::hazmat::dstu9041::fp256::from_candidate_bytes;
use crate::hazmat::dstu9041::message::L_MAX_P;
use crate::hazmat::kupyna_kmac::Kupyna256Kmac;
use crate::randombytes::{randombytes_buf, RandomError};
use core::fmt;
use zeroize::{Zeroize, Zeroizing};

const SEED_LEN: usize = L_MAX_P / 8;
const KEM_CIPHERTEXT_LEN: usize = 128;
/// Classical security level of this module's curve, in bits: the generic (Pollard rho) estimate,
/// about half the group order's size. Not a post-quantum level and not a guarantee - see
/// `docs/SECURITY.md` "Elliptic-curve exposure" (`docs/TASKS.md` T-334). The same value is exported
/// by `dstu-core-capi` and every binding, so an application can enforce its own minimum.
pub const CLASSICAL_SECURITY_BITS: u32 = 128;

/// Wire-format version, the sealed blob's first byte (T-265, D-239: a D-208 stream file follows
/// the KEM ciphertext).
pub const FORMAT_VERSION: u8 = 3;
/// `version || kem_ciphertext` - everything in front of the stream file.
const PREFIX_LEN: usize = 1 + KEM_CIPHERTEXT_LEN;
/// The bytes [`open_stream`] takes: the version byte and the KEM ciphertext.
pub const OPEN_STREAM_PREFIX_BYTES: usize = PREFIX_LEN;
/// The bytes [`seal_stream`] returns to write first: [`OPEN_STREAM_PREFIX_BYTES`], then the stream
/// file's own version byte and header.
pub const SEAL_STREAM_PREFIX_BYTES: usize = PREFIX_LEN + FILE_PREFIX_BYTES;

/// Length of a secret key's byte encoding.
pub const SECRET_KEY_BYTES: usize = 32;
/// Length of a public key's byte encoding (the curve point's `x`-coordinate).
pub const PUBLIC_KEY_BYTES: usize = 32;
/// The shortest sealed message [`open`] can accept: the sealed form of an empty message.
pub const OPEN_MIN_OVERHEAD: usize = SEAL_STREAM_PREFIX_BYTES + RECORD_OVERHEAD_BYTES;
/// The shortest sealed message: the prefix and one empty `Final` record.
const MIN_SEALED_LEN: usize = SEAL_STREAM_PREFIX_BYTES + RECORD_OVERHEAD_BYTES;
const PUBLIC_KEY_LEN: usize = 32;
/// Domain-separation label for the stream-key derivation - distinct from `crypto_box512`'s.
const KDF_LABEL: &[u8; 8] = b"cryptbox";
const KDF_MESSAGE_LEN: usize = KDF_LABEL.len() + 1 + KEM_CIPHERTEXT_LEN + PUBLIC_KEY_LEN;

/// Derives the secretstream key as `Kupyna256Kmac(key = seed, message = label || version ||
/// kem_ciphertext || recipient_public_key)`, binding the KEM ciphertext and the recipient into
/// the key - RFC 9180 §4.1's DHKEM `kem_context = concat(enc, pkRm)` (T-248, `docs/DECISIONS.md`
/// D-201). A plain `Kupyna256Kdf::derive_subkey` can't carry this: its context is a fixed 8 bytes.
/// `version` is the wire format's, so a v2 and a v3 blob never share a stream key (D-239).
fn stream_key(
    seed: &[u8; 32],
    kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    recipient: &[u8; PUBLIC_KEY_LEN],
    version: u8,
) -> Key {
    let mut message = [0u8; KDF_MESSAGE_LEN];
    let (label, rest) = message.split_at_mut(KDF_LABEL.len());
    label.copy_from_slice(KDF_LABEL);
    let (version_byte, rest) = rest.split_at_mut(1);
    version_byte[0] = version;
    let (kem, pk) = rest.split_at_mut(KEM_CIPHERTEXT_LEN);
    kem.copy_from_slice(kem_ciphertext);
    pk.copy_from_slice(recipient);
    let Ok(mut key_bytes) = Kupyna256Kmac::mac(seed, &message) else {
        unreachable!("seed is always exactly 32 bytes, Kupyna256Kmac's own mac_len")
    };
    let key = Key::from_bytes(key_bytes);
    key_bytes.zeroize();
    key
}

/// `crypto_box` can fail while sealing for one reason: the OS CSPRNG.
#[derive(Debug)]
pub enum SealError {
    Random(RandomError),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::Random(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for SealError {}

impl From<RandomError> for SealError {
    fn from(e: RandomError) -> Self {
        SealError::Random(e)
    }
}

/// `crypto_box` can fail while opening for reasons beyond a wrong key.
#[derive(Debug)]
pub enum OpenError {
    /// `sealed` is shorter than the prefix and one empty record (183 bytes), or its stream ends before a verified `Final` record - it was cut.
    Truncated,
    /// `sealed` starts with a format version byte this build does not read - a blob from an older
    /// or newer wire format. The byte is public, so this reveals nothing about the key.
    UnsupportedVersion,
    /// Any late-stage failure: wrong secret key, a tampered KEM prefix/header/ciphertext/tag, or a
    /// recovered seed whose bit length isn't exactly `L_MAX_P` - deliberately collapsed, see the
    /// module doc's "Error collapsing" section.
    InvalidCiphertext,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Truncated => write!(f, "input too short to contain a sealed message"),
            OpenError::InvalidCiphertext => write!(f, "authentication failed"),
            OpenError::UnsupportedVersion => write!(f, "unsupported sealed-box format version"),
        }
    }
}

impl core::error::Error for OpenError {}

/// Rejection-samples a scalar in `{2, ..., n-2}` (`is_valid_scalar`) - shared by [`SecretKey::generate`]
/// (a long-term key) and [`seal`] (a fresh ephemeral key per call). Mirrors
/// `crypto_sign::SigningKey::generate`'s own pattern: zeroize each rejected candidate immediately,
/// never a modulo reduction (`n` is not a power of two - that would bias small residues).
fn random_valid_scalar() -> Result<Zeroizing<[u8; 32]>, RandomError> {
    loop {
        let mut candidate = Zeroizing::new([0u8; 32]);
        randombytes_buf(&mut candidate[..])?;
        if is_valid_scalar(&candidate) {
            return Ok(candidate);
        }
    }
}

/// Embeds a 25-byte seed into the low-order bytes of a zero-padded 32-byte buffer - see the module
/// doc's "Hybrid via KDF" section for why this, not a fresh KDF variant, is the right fix for the
/// length mismatch.
fn embed_seed(seed: &[u8; SEED_LEN]) -> [u8; 32] {
    let mut embedded = [0u8; 32];
    embedded[32 - SEED_LEN..].copy_from_slice(seed);
    embedded
}

/// A `crypto_box` private key - the DSTU 9041 scalar `e`.
pub struct SecretKey {
    e: [u8; 32],
    /// `e * P`, computed once here: `open` binds the recipient public key into the KDF
    /// (D-201), and a full ladder per call was 28-30% of `open` (T-287).
    public: PublicKey,
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.e.zeroize();
    }
}

impl SecretKey {
    fn from_valid_scalar(e: &[u8; 32]) -> Self {
        let public = PublicKey(base_point().scalar_multiply(e));
        SecretKey { e: *e, public }
    }

    /// Builds a secret key from a big-endian 32-byte scalar. Returns `None` if it's outside the
    /// valid range `{2, ..., n-2}` (`hazmat::dstu9041::curve256::is_valid_scalar`).
    #[must_use]
    pub fn from_bytes(e: &[u8; 32]) -> Option<Self> {
        if is_valid_scalar(e) {
            Some(Self::from_valid_scalar(e))
        } else {
            None
        }
    }

    /// Generates a fresh secret key from the OS CSPRNG - libsodium's `crypto_box_keypair()`
    /// equivalent (its public-key half is [`Self::public_key`]).
    ///
    /// # Errors
    ///
    /// Returns [`RandomError`] if the OS CSPRNG fails while drawing a candidate.
    #[cfg(any(feature = "std", feature = "getrandom"))]
    pub fn generate() -> Result<Self, RandomError> {
        random_valid_scalar().map(|e| Self::from_valid_scalar(&e))
    }

    /// Returns `e`'s big-endian 32-byte encoding, so a generated key can be persisted and later
    /// reloaded via [`Self::from_bytes`]. The returned array is wiped on drop (T-340); a copy
    /// made from it is the caller's to wipe.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.e)
    }

    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.public
    }
}

/// A `crypto_box` public key - a curve point's `x`-coordinate only (32 bytes), see the module
/// doc's own section on why this compression is safe.
#[derive(Clone, Copy)]
pub struct PublicKey(Point);

impl PublicKey {
    /// Reconstructs a public key from its compressed 32-byte `x`-coordinate encoding. Returns
    /// `None` if `bytes` isn't a valid field element, or doesn't reconstruct to a point inside the
    /// base point's own prime-order subgroup (`curve256::point_from_x`'s own rejection gauntlet).
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        from_candidate_bytes(bytes)
            .and_then(point_from_x)
            .map(PublicKey)
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.x.to_be_bytes()
    }
}

/// The KEM half of every sealing entry point: a fresh random seed wrapped to `recipient` under a
/// fresh ephemeral key, and the stream key derived from it for wire format `version` - see the
/// module doc's "Hybrid via KDF" section.
fn encapsulate(
    recipient: &PublicKey,
    version: u8,
) -> Result<([u8; KEM_CIPHERTEXT_LEN], Key), RandomError> {
    let mut seed = [0u8; SEED_LEN];
    randombytes_buf(&mut seed)?;
    let mut epsilon = match random_valid_scalar() {
        Ok(epsilon) => epsilon,
        Err(e) => {
            seed.zeroize();
            return Err(e);
        }
    };
    // Unreachable: `seed` is always exactly SEED_LEN bytes at message_bits=L_MAX_P (can't trigger
    // `InvalidMessage`), and `epsilon` is already validated by `random_valid_scalar` (can't
    // trigger `InvalidEphemeralKey`).
    let Ok(kem_ciphertext) = dstu9041_encrypt(&seed, L_MAX_P, recipient.0, &epsilon) else {
        unreachable!("seed/epsilon are always valid by construction")
    };
    epsilon.zeroize();

    let mut embedded = embed_seed(&seed);
    seed.zeroize();
    let key = stream_key(&embedded, &kem_ciphertext, &recipient.to_bytes(), version);
    embedded.zeroize();
    Ok((kem_ciphertext, key))
}

/// The KEM half of every opening entry point: recovers the seed under `secret` and derives the
/// stream key for wire format `version`. Every failure is [`OpenError::InvalidCiphertext`].
fn decapsulate(
    kem_ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    secret: &SecretKey,
    version: u8,
) -> Result<Key, OpenError> {
    let (mut seed_padded, bit_len) =
        dstu9041_decrypt(kem_ciphertext, &secret.e).map_err(|_| OpenError::InvalidCiphertext)?;
    // The sender chooses `bit_len`: a KEM ciphertext made by hand for a shorter message passes
    // every check inside `decrypt`. Only the one length `seal` uses is accepted.
    if bit_len != L_MAX_P {
        seed_padded.zeroize();
        return Err(OpenError::InvalidCiphertext);
    }

    let mut embedded = embed_seed(&seed_padded);
    seed_padded.zeroize();
    let key = stream_key(
        &embedded,
        kem_ciphertext,
        &secret.public_key().to_bytes(),
        version,
    );
    embedded.zeroize();
    Ok(key)
}

/// Starts sealing a message of any length to `recipient` as a stream (T-265): returns the
/// [`FileEncryptor`] for its records and the [`SEAL_STREAM_PREFIX_BYTES`]-byte prefix to write
/// first. Drive the encryptor as the stream-file codec documents (every full
/// [`CHUNK_BYTES`] chunk with `seal_chunk`, the last `0..=CHUNK_BYTES` bytes with `seal_final`);
/// the bytes are then exactly what [`seal`] returns, and [`open`]/[`open_stream`] read them. The
/// stream key never leaves the library.
///
/// # Errors
///
/// Returns [`SealError::Random`] if the OS CSPRNG fails - the only way this can fail.
pub fn seal_stream(
    recipient: &PublicKey,
) -> Result<(FileEncryptor, [u8; SEAL_STREAM_PREFIX_BYTES]), SealError> {
    let (kem_ciphertext, key) = encapsulate(recipient, FORMAT_VERSION)?;
    let (enc, file_prefix) = match FileEncryptor::init(&key) {
        Ok(ok) => ok,
        Err(FileError::Random(e)) => return Err(SealError::Random(e)),
        // `FileEncryptor::init`'s only failure mode is the OS CSPRNG call for its header.
        Err(_) => unreachable!("FileEncryptor::init only ever fails via FileError::Random"),
    };
    let mut prefix = [0u8; SEAL_STREAM_PREFIX_BYTES];
    prefix[0] = FORMAT_VERSION;
    prefix[1..PREFIX_LEN].copy_from_slice(&kem_ciphertext);
    prefix[PREFIX_LEN..].copy_from_slice(&file_prefix);
    Ok((enc, prefix))
}

/// Starts opening a message sealed by [`seal`] or [`seal_stream`] (T-265): `prefix` is its first
/// [`OPEN_STREAM_PREFIX_BYTES`] bytes. Feed the returned [`FileDecryptor`] everything after them,
/// as the stream-file codec documents: a record's plaintext comes out only once it verifies, the
/// `Final` record's only from `finish`, once the input is known to end there.
///
/// # Errors
///
/// Returns [`OpenError::UnsupportedVersion`] if `prefix` does not start with this format's version
/// byte (checked before `secret` is used), or [`OpenError::InvalidCiphertext`] if the KEM
/// ciphertext does not open under `secret`.
pub fn open_stream(
    prefix: &[u8; OPEN_STREAM_PREFIX_BYTES],
    secret: &SecretKey,
) -> Result<FileDecryptor, OpenError> {
    if prefix[0] != FORMAT_VERSION {
        return Err(OpenError::UnsupportedVersion);
    }
    let mut kem_ciphertext = [0u8; KEM_CIPHERTEXT_LEN];
    kem_ciphertext.copy_from_slice(&prefix[1..]);
    let key = decapsulate(&kem_ciphertext, secret, FORMAT_VERSION)?;
    Ok(FileDecryptor::new(&key))
}

/// The exact length [`seal`] returns for a `message_len`-byte message, or `None` if it overflows
/// `usize`: the prefix, the message, and one record overhead per started [`CHUNK_BYTES`] chunk -
/// at least one, since an empty message is one empty `Final` record.
#[must_use]
pub fn sealed_len(message_len: usize) -> Option<usize> {
    let records = message_len.div_ceil(CHUNK_BYTES).max(1);
    records
        .checked_mul(RECORD_OVERHEAD_BYTES)?
        .checked_add(message_len)?
        .checked_add(SEAL_STREAM_PREFIX_BYTES)
}

/// Encrypts `message` (any length) to `recipient`, drawing a fresh random seed and ephemeral key
/// internally - see the module doc's "Hybrid via KDF" section. The in-memory form of
/// [`seal_stream`]; the result is [`sealed_len`]`(message.len())` bytes.
///
/// # Errors
///
/// Returns [`SealError::Random`] if the OS CSPRNG fails - the only way this can fail.
pub fn seal(message: &[u8], recipient: &PublicKey) -> Result<Vec<u8>, SealError> {
    let (mut enc, prefix) = seal_stream(recipient)?;
    let mut out = Vec::with_capacity(sealed_len(message.len()).unwrap_or(0));
    out.extend_from_slice(&prefix);
    if seal_all(&mut enc, message, &mut out).is_err() {
        unreachable!(
            "a fresh encryptor over an in-memory message: never finalized, chunks exact by \
             construction, far below the record counter's limit"
        )
    }
    Ok(out)
}

/// Decrypts `sealed` (as produced by [`seal`] or [`seal_stream`]) under `secret` - the in-memory
/// form of [`open_stream`]. Partially decrypted plaintext is zeroized before an error returns.
///
/// # Errors
///
/// Returns [`OpenError::UnsupportedVersion`] if `sealed`'s first byte is not this build's format
/// version (a blob from 0.4-0.6 included, T-310), [`OpenError::Truncated`] if
/// it is shorter than the minimum possible length or its stream ends before a verified `Final`
/// record, or [`OpenError::InvalidCiphertext`] for any other failure - see the module doc's
/// "Error collapsing" section.
pub fn open(sealed: &[u8], secret: &SecretKey) -> Result<Vec<u8>, OpenError> {
    let Some(&version) = sealed.first() else {
        return Err(OpenError::Truncated);
    };
    if version != FORMAT_VERSION {
        return Err(OpenError::UnsupportedVersion);
    }
    if sealed.len() < MIN_SEALED_LEN {
        return Err(OpenError::Truncated);
    }
    let (prefix, file) = sealed.split_at(PREFIX_LEN);
    let Ok(prefix) = <&[u8; PREFIX_LEN]>::try_from(prefix) else {
        return Err(OpenError::Truncated);
    };
    let mut dec = open_stream(prefix, secret)?;
    open_all(&mut dec, file).map_err(|e| match e {
        FileError::Truncated => OpenError::Truncated,
        _ => OpenError::InvalidCiphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sender can wrap a message of any length in a valid KEM ciphertext; only a full seed is
    /// taken as one.
    #[test]
    #[cfg_attr(miri, ignore = "slow ladder under Miri, docs/TASKS.md T-100")]
    fn a_kem_message_that_is_not_a_full_seed_is_refused() {
        let secret = SecretKey::generate().unwrap();
        let kem = |bits: usize| {
            let epsilon = random_valid_scalar().unwrap();
            let message = std::vec![0x5a; bits / 8];
            dstu9041_encrypt(&message, bits, secret.public_key().0, &epsilon).unwrap()
        };
        assert!(decapsulate(&kem(L_MAX_P), &secret, FORMAT_VERSION).is_ok());
        for bits in [8, L_MAX_P - 8] {
            assert!(matches!(
                decapsulate(&kem(bits), &secret, FORMAT_VERSION),
                Err(OpenError::InvalidCiphertext)
            ));
        }
    }

    /// T-287: the public key cached at construction is `e * P`, for a loaded and a generated key.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "four scalar multiplications; the cache is also exercised by round_trip under Miri"
    )]
    fn cached_public_key_is_base_point_times_e() {
        let mut e = [0u8; 32];
        e[32 - 1] = 7;
        let loaded = SecretKey::from_bytes(&e).unwrap();
        let generated = SecretKey::generate().unwrap();
        for key in [&loaded, &generated] {
            let expected = base_point()
                .scalar_multiply(&key.to_bytes())
                .x
                .to_be_bytes();
            assert_eq!(key.public_key().to_bytes(), expected);
        }
    }

    /// T-248: the KEM ciphertext (first, middle and last byte), the recipient key (first and last
    /// byte) and the seed all feed the stream key - the property a round-trip test cannot show.
    #[test]
    fn stream_key_binds_kem_ciphertext_recipient_and_seed() {
        let seed = [0x11u8; 32];
        let kem = [0x22u8; KEM_CIPHERTEXT_LEN];
        let pk = [0x33u8; PUBLIC_KEY_LEN];
        let base = *stream_key(&seed, &kem, &pk, FORMAT_VERSION).as_bytes();

        for i in [0, KEM_CIPHERTEXT_LEN / 2, KEM_CIPHERTEXT_LEN - 1] {
            let mut kem2 = kem;
            kem2[i] ^= 1;
            assert_ne!(
                *stream_key(&seed, &kem2, &pk, FORMAT_VERSION).as_bytes(),
                base,
                "kem byte {i}"
            );
        }
        for i in [0, PUBLIC_KEY_LEN - 1] {
            let mut pk2 = pk;
            pk2[i] ^= 1;
            assert_ne!(
                *stream_key(&seed, &kem, &pk2, FORMAT_VERSION).as_bytes(),
                base,
                "pk byte {i}"
            );
        }
        let mut seed2 = seed;
        seed2[0] ^= 1;
        assert_ne!(
            *stream_key(&seed2, &kem, &pk, FORMAT_VERSION).as_bytes(),
            base
        );
        assert_eq!(
            *stream_key(&seed, &kem, &pk, FORMAT_VERSION).as_bytes(),
            base
        );
    }

    /// D-239: the format version is bound into the key, so a v2 and a v3 blob over the same KEM
    /// output never share a stream key.
    #[test]
    fn stream_key_separates_the_format_versions() {
        let seed = [0x11u8; 32];
        let kem = [0x22u8; KEM_CIPHERTEXT_LEN];
        let pk = [0x33u8; PUBLIC_KEY_LEN];
        assert_ne!(
            *stream_key(&seed, &kem, &pk, FORMAT_VERSION).as_bytes(),
            *stream_key(&seed, &kem, &pk, 2).as_bytes()
        );
    }
}
