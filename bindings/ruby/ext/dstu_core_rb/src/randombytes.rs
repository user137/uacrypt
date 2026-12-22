//! `randombytes` wrapper - see [`dstu_core::randombytes`] (OS CSPRNG via `getrandom`).

use crate::util::IntoDstuError;
use magnus::{Error, RString, Ruby};

/// Returns `size` cryptographically secure random bytes from the OS CSPRNG.
pub fn randombytes_buf(ruby: &Ruby, size: usize) -> Result<RString, Error> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(size)
        .map_err(|_| Error::new(ruby.exception_arg_error(), "size is too large"))?;
    buf.resize(size, 0u8);
    dstu_core::randombytes::randombytes_buf(&mut buf).dstu(ruby)?;
    Ok(ruby.str_from_slice(&buf))
}
