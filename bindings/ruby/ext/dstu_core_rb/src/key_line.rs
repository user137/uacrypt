//! `dstu_core::key_line` wrapper (T-348): keys as the lines of text `uacrypt` keeps in its files.

use crate::util::IntoDstuError;
use dstu_core::key_line::{decode, encode, KeyKind};
use magnus::{Error, RString, Ruby};

fn kind_from_name(ruby: &Ruby, name: &str) -> Result<KeyKind, Error> {
    KeyKind::from_name(name).ok_or_else(|| {
        Error::new(
            ruby.exception_arg_error(),
            "unknown key kind, expected e.g. \"box384-public\"",
        )
    })
}

/// The key line `uacrypt` keeps in a key file: `key` as text that names its kind, final newline
/// included. `kind` is the kind's name, as `uacrypt key-import --kind` takes it: `symmetric` (a
/// secretstream key), or `sign163`, `sign257`, `sign431`, `box256`, `box384`, `box512` followed by
/// `-secret` or `-public`. Only the key's length is checked. A line of a secret kind is as secret as
/// the key.
pub fn key_line_encode(ruby: &Ruby, kind: String, key: RString) -> Result<RString, Error> {
    let line = encode(kind_from_name(ruby, &kind)?, &key.to_bytes())
        .map_err(|e| Error::new(ruby.exception_arg_error(), e.to_string()))?;
    Ok(ruby.str_from_slice(line.as_bytes()))
}

/// The raw key in a key line that must hold a key of the `expected_kind` (see [`key_line_encode`]).
/// Refuses a damaged line, and a line of another kind.
pub fn key_line_decode(
    ruby: &Ruby,
    expected_kind: String,
    line: RString,
) -> Result<RString, Error> {
    let key = decode(kind_from_name(ruby, &expected_kind)?, &line.to_bytes()).dstu(ruby)?;
    Ok(ruby.str_from_slice(key.as_bytes()))
}
