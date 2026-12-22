//! Small helpers shared by every `crypto_*` wrapper module - fixed-length conversion from a
//! caller-supplied `Buffer` (arbitrary length) to the fixed-size array `dstu_core`'s own API
//! expects, and a one-line `Result<T, E: Display> -> napi::Result<T>` bridge so every wrapper
//! function doesn't hand-write the same `.map_err(...)`. Mirrors `bindings/python/src/util.rs`.

use dstu_core::Zeroizing;

/// The error category every failure carries as its JavaScript `code` (T-335, `docs/api-spec.md`):
/// a caller-input mistake, a failed cryptographic check, or a call the object's state does not
/// allow (a hasher used after `finalize`).
#[derive(Clone, Copy, Debug)]
pub enum Category {
    Argument,
    Crypto,
    State,
}

impl AsRef<str> for Category {
    fn as_ref(&self) -> &str {
        match self {
            Category::Argument => "ERR_DSTU_ARGUMENT",
            Category::Crypto => "ERR_DSTU_CRYPTO",
            Category::State => "ERR_DSTU_STATE",
        }
    }
}

pub type Error = napi::Error<Category>;
pub type Result<T> = core::result::Result<T, Error>;

pub fn argument(reason: impl Into<String>) -> Error {
    Error::new(Category::Argument, reason.into())
}

pub fn crypto(reason: impl Into<String>) -> Error {
    Error::new(Category::Crypto, reason.into())
}

pub fn state(reason: impl Into<String>) -> Error {
    Error::new(Category::State, reason.into())
}

/// Converts a `Buffer`-derived byte slice to a fixed-size array, raising an argument error if the
/// length is wrong.
pub fn to_array<const N: usize>(bytes: &[u8], name: &str) -> Result<[u8; N]> {
    <[u8; N]>::try_from(bytes).map_err(|_| wrong_length::<N>(bytes, name))
}

/// [`to_array`] for a secret key: the copy is filled in place and wiped on drop (T-340).
pub fn to_secret_array<const N: usize>(bytes: &[u8], name: &str) -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0u8; N]);
    if bytes.len() != N {
        return Err(wrong_length::<N>(bytes, name));
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

fn wrong_length<const N: usize>(bytes: &[u8], name: &str) -> Error {
    argument(format!(
        "{name} must be exactly {N} bytes, got {}",
        bytes.len()
    ))
}

/// A JavaScript number taken exactly as given, or refused. napi's own integer conversions turn
/// `NaN` into 0, drop a fraction and wrap a large value, so a mistake would pick another subkey,
/// another strength or another length without an error (T-344). `max` is at most
/// `Number.MAX_SAFE_INTEGER`, up to which every integer is a distinct `f64`.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)] // exact: a whole number in 0..=max, and max <= 2^53 - 1
pub fn whole_number(value: f64, max: u64, name: &str) -> Result<u64> {
    if value.fract() == 0.0 && (0.0..=max as f64).contains(&value) {
        Ok(value as u64)
    } else {
        Err(argument(format!(
            "{name} must be a whole non-negative number, at most {max}, got {value}"
        )))
    }
}

/// [`whole_number`] for a one-byte value.
#[allow(clippy::cast_possible_truncation)] // whole_number bounds it by u8::MAX
pub fn byte_number(value: f64, name: &str) -> Result<u8> {
    whole_number(value, u64::from(u8::MAX), name).map(|n| n as u8)
}

/// Bridges any `dstu_core` error (all of which implement `Display`) onto a crypto error.
pub trait IntoDstuError<T> {
    fn dstu(self) -> Result<T>;
}

impl<T, E: core::fmt::Display> IntoDstuError<T> for core::result::Result<T, E> {
    fn dstu(self) -> Result<T> {
        self.map_err(|e| crypto(e.to_string()))
    }
}
