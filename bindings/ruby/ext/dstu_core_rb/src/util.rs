//! Small helpers shared by every `crypto_*` wrapper module - fixed-length conversion from a
//! caller-supplied Ruby `String` (arbitrary length) to the fixed-size array `dstu_core`'s own API
//! expects, and a one-line `Result<T, E: Display> -> Result<T, magnus::Error>` bridge onto
//! [`crate::error::dstu_error`] so every wrapper function doesn't hand-write the same `.map_err`.

use dstu_core::Zeroizing;
use magnus::{value::ReprValue, Error, Integer, Ruby, Value};

/// Converts a Ruby `String`'s bytes to a fixed-size array, raising `ArgumentError` (not
/// `DstuCore::Error` - this is a caller-input mistake, not a crypto operation failure) if the
/// length is wrong.
pub fn to_array<const N: usize>(ruby: &Ruby, bytes: &[u8], name: &str) -> Result<[u8; N], Error> {
    <[u8; N]>::try_from(bytes).map_err(|_| wrong_length::<N>(ruby, bytes, name))
}

/// [`to_array`] for a secret key: the copy is filled in place and wiped on drop (T-340).
pub fn to_secret_array<const N: usize>(
    ruby: &Ruby,
    bytes: &[u8],
    name: &str,
) -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0u8; N]);
    if bytes.len() != N {
        return Err(wrong_length::<N>(ruby, bytes, name));
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

/// A Ruby `Integer` in the parameter's own range, or `ArgumentError`. `magnus`'s conversion to a
/// narrow type raises `RangeError` instead and drops the fraction of a `Float` first, so that a
/// strength of `0.5` was the weakest preset.
pub fn to_int<T: TryFrom<i64>>(ruby: &Ruby, value: Value, name: &str) -> Result<T, Error> {
    Integer::from_value(value)
        .and_then(|i| i.to_i64().ok())
        .and_then(|i| T::try_from(i).ok())
        .ok_or_else(|| {
            Error::new(
                ruby.exception_arg_error(),
                format!(
                    "{name} must be a whole number in range, got {}",
                    value.inspect()
                ),
            )
        })
}

fn wrong_length<const N: usize>(ruby: &Ruby, bytes: &[u8], name: &str) -> Error {
    Error::new(
        ruby.exception_arg_error(),
        format!("{name} must be exactly {N} bytes, got {}", bytes.len()),
    )
}

/// Bridges any `dstu_core` error (all of which implement `Display`) onto
/// [`crate::error::dstu_error`].
pub trait IntoDstuError<T> {
    fn dstu(self, ruby: &Ruby) -> Result<T, Error>;
}

impl<T, E: core::fmt::Display> IntoDstuError<T> for Result<T, E> {
    fn dstu(self, ruby: &Ruby) -> Result<T, Error> {
        self.map_err(|e| Error::new(crate::error::dstu_error(ruby), e.to_string()))
    }
}
