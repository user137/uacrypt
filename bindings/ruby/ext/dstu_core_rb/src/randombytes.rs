//! `randombytes` wrapper - see [`dstu_core::randombytes`] (OS CSPRNG via `getrandom`).

use crate::util::{to_int, IntoDstuError};
use magnus::{Error, RString, Ruby, Value};

/// Returns `size` cryptographically secure random bytes from the OS CSPRNG.
pub fn randombytes_buf(ruby: &Ruby, size: Value) -> Result<RString, Error> {
    let size = to_int(ruby, size, "size")?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(size)
        .map_err(|_| Error::new(ruby.exception_arg_error(), "size is too large"))?;
    buf.resize(size, 0u8);
    dstu_core::randombytes::randombytes_buf(&mut buf).dstu(ruby)?;
    Ok(ruby.str_from_slice(&buf))
}
