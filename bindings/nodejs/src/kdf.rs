//! `crypto_kdf` wrapper - see `dstu_core::crypto_kdf` (Kupyna-256-KDF).

use crate::util::Result;
use crate::util::{to_array, to_secret_array, whole_number, IntoDstuError};
use dstu_core::crypto_kdf::MasterKey;
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

/// `Number.MAX_SAFE_INTEGER`: above it two different integers can be the same `number`.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Generates a fresh 32-byte `crypto_kdf` master key from the OS CSPRNG.
#[napi(js_name = "kdfKeygen")]
pub fn kdf_keygen() -> Result<Buffer> {
    MasterKey::generate()
        .dstu()
        .map(|key| Buffer::from(key.as_bytes().to_vec()))
}

/// Derives a 32-byte subkey from `master_key`. `context` must be exactly 8 bytes. Different
/// `subkey_id`/`context` values (holding the others fixed) produce different, unrelated-looking
/// subkeys; the same inputs always re-derive the same subkey.
///
/// `subkey_id` is a plain JS `number`, not `BigInt`: a whole number from 0 to
/// `Number.MAX_SAFE_INTEGER`. Anything else is refused, since a rounded id would give the subkey
/// of another id.
#[napi(js_name = "kdfDeriveSubkey")]
pub fn kdf_derive_subkey(master_key: Buffer, subkey_id: f64, context: Buffer) -> Result<Buffer> {
    let subkey_id = whole_number(subkey_id, MAX_SAFE_INTEGER, "subkey_id")?;
    let master_key = MasterKey::from_bytes(*to_secret_array::<32>(&master_key, "master_key")?);
    let context = to_array::<8>(&context, "context")?;
    Ok(Buffer::from(
        master_key.derive_subkey(subkey_id, &context).to_vec(),
    ))
}
