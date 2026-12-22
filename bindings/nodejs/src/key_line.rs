//! `dstu_core::key_line` wrapper (T-348): keys as the lines of text `uacrypt` keeps in its files.

use crate::util::{argument, IntoDstuError, Result};
use dstu_core::key_line::{decode, encode, KeyKind};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

fn kind_from_name(name: &str) -> Result<KeyKind> {
    KeyKind::from_name(name)
        .ok_or_else(|| argument("unknown key kind, expected e.g. \"box384-public\""))
}

/// The key line `uacrypt` keeps in a key file: `key` as text that names its kind, final newline
/// included. `kind` is the kind's name, as `uacrypt key-import --kind` takes it: `symmetric` (a
/// secretstream key), or `sign163`, `sign257`, `sign431`, `box256`, `box384`, `box512` followed by
/// `-secret` or `-public`. Only the key's length is checked. A line of a secret kind is as secret as
/// the key.
#[napi(js_name = "keyLineEncode")]
pub fn key_line_encode(kind: String, key: Buffer) -> Result<Buffer> {
    let line = encode(kind_from_name(&kind)?, &key).map_err(|e| argument(e.to_string()))?;
    Ok(Buffer::from(line.as_bytes().to_vec()))
}

/// The raw key in a key line that must hold a key of the `expected_kind` (see [`key_line_encode`]).
/// Refuses a damaged line, and a line of another kind.
#[napi(js_name = "keyLineDecode")]
pub fn key_line_decode(expected_kind: String, line: Buffer) -> Result<Buffer> {
    let key = decode(kind_from_name(&expected_kind)?, &line).dstu()?;
    Ok(Buffer::from(key.as_bytes().to_vec()))
}
