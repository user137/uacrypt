//! Rust implementations of Ukrainian DSTU cryptographic standards (Kalyna, Kupyna, Strumok, DSTU 4145, DSTU 9041).
//!
//! **Pre-release and provisional — not independently audited.** Kalyna and Kupyna are
//! dual-oracle-verified against official test vectors. Kalyna's modes of operation and Kupyna's KMAC
//! follow the DSTU 7624:2014 and 7564:2014 texts as read from their draft editions, including where
//! UAPKI and Bouncy Castle differ (`docs/DECISIONS.md` D-204–D-206, `docs/COMPATIBILITY.md`); the
//! final published editions have not been checked.
//! Strumok's keystream generator is confirmed against the primary DSTU 8845:2019 text itself
//! (`docs/DECISIONS.md` D-197); its `Tᵢ[a]`/`Mulα`/`Mulα⁻¹` constant tables are derived in full
//! by unit tests (D-263). This crate makes
//! **no claim of side-channel (SPA/DPA) resistance**. See
//! `docs/SECURITY.md` and `docs/DECISIONS.md` in the project repository for the full threat model, citations,
//! and per-construction status.
//!
//! # Which module
//!
//! | Job | Module |
//! |---|---|
//! | Encrypt a message with a shared key | [`crypto_secretbox`] |
//! | Encrypt a file or stream with a shared key | [`crypto_secretstream`] (`FileEncryptor`) |
//! | Encrypt to someone's public key | [`crypto_box384`] |
//! | Sign and verify | [`crypto_sign257`], or [`crypto_sign431`] for about 192-bit security |
//! | Authenticate with a shared key | [`crypto_auth`] |
//! | Hash | [`crypto_generichash`] |
//! | Derive keys from a master key | [`crypto_kdf`] |
//! | Hash a password, derive a key from one | `crypto_pwhash` (feature `pwhash`) |
//! | A raw DSTU primitive or mode, for interoperability | [`hazmat`] |
//!
//! Signatures here are not qualified electronic signatures (KEP): the crate reads no `.p7s`,
//! `.asice` or certificate, and has no state-expertise conclusion.

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(clippy::pedantic)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod crypto_auth;
#[cfg(feature = "std")]
pub mod crypto_box;
#[cfg(feature = "std")]
pub mod crypto_box384;
#[cfg(feature = "std")]
pub mod crypto_box512;
pub mod crypto_generichash;
pub mod crypto_kdf;
#[cfg(feature = "pwhash")]
pub mod crypto_pwhash;
#[cfg(feature = "std")]
pub mod crypto_secretbox;
pub mod crypto_secretstream;
pub mod crypto_sign;
pub mod crypto_sign257;
pub mod crypto_sign431;
#[cfg(feature = "std")]
pub mod crypto_stream;
pub mod hazmat;
pub mod key_line;
#[cfg(any(feature = "std", feature = "getrandom"))]
pub mod randombytes;
#[cfg(feature = "selftest")]
pub mod selftest;

/// What a secret key's `to_bytes` returns: the bytes, wiped on drop.
pub use zeroize::Zeroizing;

/// Compiles and runs every README example.
#[cfg(all(doctest, feature = "pwhash"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
