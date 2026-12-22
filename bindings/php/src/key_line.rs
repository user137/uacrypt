//! `dstu_core::key_line` wrapper (T-348): keys as the lines of text `uacrypt` keeps in its files.

use ext_php_rs::{
    binary::Binary, builders::ModuleBuilder, exception::PhpException, php_function, wrap_function,
};

use crate::error::{value_error, IntoDstuException};
use dstu_core::key_line::{decode, encode, KeyKind};

fn argument(message: String) -> PhpException {
    PhpException::new(message, 0, value_error())
}

fn kind_from_name(name: &str) -> Result<KeyKind, PhpException> {
    KeyKind::from_name(name)
        .ok_or_else(|| argument("unknown key kind, expected e.g. \"box384-public\"".to_string()))
}

/// The key line `uacrypt` keeps in a key file: `key` as text that names its kind, final newline
/// included. `kind` is the kind's name, as `uacrypt key-import --kind` takes it: `symmetric` (a
/// secretstream key), or `sign163`, `sign257`, `sign431`, `box256`, `box384`, `box512` followed by
/// `-secret` or `-public`. Only the key's length is checked. A line of a secret kind is as secret as
/// the key.
#[php_function]
pub fn dstu_core_key_line_encode(
    kind: String,
    key: Binary<u8>,
) -> Result<Binary<u8>, PhpException> {
    let line = encode(kind_from_name(&kind)?, &key).map_err(|e| argument(e.to_string()))?;
    Ok(Binary::from(line.as_bytes().to_vec()))
}

/// The raw key in a key line that must hold a key of the `expected_kind` (see [`dstu_core_key_line_encode`]).
/// Refuses a damaged line, and a line of another kind.
#[php_function]
pub fn dstu_core_key_line_decode(
    expected_kind: String,
    line: Binary<u8>,
) -> Result<Binary<u8>, PhpException> {
    let key = decode(kind_from_name(&expected_kind)?, &line).dstu()?;
    Ok(Binary::from(key.as_bytes().to_vec()))
}

/// Registers this module's functions - see `secretbox::register`'s doc comment for why each
/// module registers its own.
pub fn register(module: ModuleBuilder) -> ModuleBuilder {
    module
        .function(wrap_function!(dstu_core_key_line_encode))
        .function(wrap_function!(dstu_core_key_line_decode))
}
