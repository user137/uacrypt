//! `dstu_core::key_line` wrapper (T-348): keys as the lines of text `uacrypt` keeps in its files.

use crate::util::IntoDstuError;
use dstu_core::key_line::{decode, encode, KeyKind};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

fn kind_from_name(name: &str) -> PyResult<KeyKind> {
    KeyKind::from_name(name)
        .ok_or_else(|| PyValueError::new_err("unknown key kind, expected e.g. \"box384-public\""))
}

/// The key line `uacrypt` keeps in a key file: `key` as text that names its kind, final newline
/// included. `kind` is the kind's name, as `uacrypt key-import --kind` takes it: `symmetric` (a
/// secretstream key), or `sign163`, `sign257`, `sign431`, `box256`, `box384`, `box512` followed by
/// `-secret` or `-public`. Only the key's length is checked. A line of a secret kind is as secret as
/// the key.
#[pyfunction]
pub fn key_line_encode(kind: &str, key: &[u8]) -> PyResult<Vec<u8>> {
    let line =
        encode(kind_from_name(kind)?, key).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(line.as_bytes().to_vec())
}

/// The raw key in a key line that must hold a key of the `expected_kind` (see [`key_line_encode`]).
/// Refuses a damaged line, and a line of another kind.
#[pyfunction]
pub fn key_line_decode(expected_kind: &str, line: &[u8]) -> PyResult<Vec<u8>> {
    let key = decode(kind_from_name(expected_kind)?, line).dstu()?;
    Ok(key.as_bytes().to_vec())
}
