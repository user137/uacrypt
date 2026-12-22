//! Small helper shared by every `crypto_*` wrapper module - fixed-length conversion from a
//! caller-supplied PHP binary string (arbitrary length) to the fixed-size array `dstu_core`'s own
//! API expects.

use dstu_core::Zeroizing;
use ext_php_rs::exception::PhpException;

use crate::error::value_error;

/// Converts a byte slice to a fixed-size array, raising `\ValueError` (not `DstuCoreException` -
/// this is a caller-input mistake, not a crypto operation failure) if the length is wrong.
pub fn to_array<const N: usize>(bytes: &[u8], name: &str) -> Result<[u8; N], PhpException> {
    <[u8; N]>::try_from(bytes).map_err(|_| wrong_length::<N>(bytes, name))
}

/// [`to_array`] for a secret key: the copy is filled in place and wiped on drop (T-340).
pub fn to_secret_array<const N: usize>(
    bytes: &[u8],
    name: &str,
) -> Result<Zeroizing<[u8; N]>, PhpException> {
    let mut out = Zeroizing::new([0u8; N]);
    if bytes.len() != N {
        return Err(wrong_length::<N>(bytes, name));
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

/// A PHP `int` in the parameter's own range, or `\ValueError`: the conversion to a narrow type
/// raises `\TypeError` instead, which is no category of `docs/api-spec.md`.
pub fn to_int<T: TryFrom<i64>>(value: i64, name: &str) -> Result<T, PhpException> {
    T::try_from(value)
        .map_err(|_| PhpException::new(format!("{name} is out of range"), 0, value_error()))
}

fn wrong_length<const N: usize>(bytes: &[u8], name: &str) -> PhpException {
    PhpException::new(
        format!("{name} must be exactly {N} bytes, got {}", bytes.len()),
        0,
        value_error(),
    )
}

/// Raises `E_DEPRECATED` with `message` and reports whether the caller's error handler turned it
/// into an exception. If so, the caller returns at once, as a natively deprecated PHP function
/// would: PHP discards the placeholder return value and throws the pending exception.
pub fn deprecation_threw(message: &str) -> bool {
    ext_php_rs::error::php_error(&ext_php_rs::flags::ErrorType::Deprecated, message);
    ext_php_rs::zend::ExecutorGlobals::has_exception()
}
