//! `randombytes` wrapper - see `dstu_core::randombytes` (OS CSPRNG via `getrandom`).

use crate::util::Result;
use crate::util::{argument, whole_number, IntoDstuError};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

/// Returns `size` cryptographically secure random bytes from the OS CSPRNG. `size` must be a whole
/// number from 0 to 2^32 - 1.
#[napi(js_name = "randombytesBuf")]
pub fn randombytes_buf(size: f64) -> Result<Buffer> {
    let size = usize::try_from(whole_number(size, u64::from(u32::MAX), "size")?)
        .map_err(|_| argument("size is too large"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(size)
        .map_err(|_| argument("size is too large"))?;
    buf.resize(size, 0u8);
    dstu_core::randombytes::randombytes_buf(&mut buf).dstu()?;
    Ok(Buffer::from(buf))
}
