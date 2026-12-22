//! `randombytes` wrapper - see [`dstu_core::randombytes`] (OS CSPRNG via `getrandom`).

use crate::util::IntoDstuError;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

/// Returns `size` cryptographically secure random bytes from the OS CSPRNG.
#[pyfunction]
pub fn randombytes_buf(size: usize) -> PyResult<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(size)
        .map_err(|_| PyValueError::new_err("size is too large"))?;
    buf.resize(size, 0u8);
    dstu_core::randombytes::randombytes_buf(&mut buf).dstu()?;
    Ok(buf)
}
