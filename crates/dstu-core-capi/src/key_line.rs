//! C ABI for `dstu_core::key_line` (T-348, D-285): the text form of a key that `uacrypt` reads and
//! writes.

use crate::error::DstuStatus;
use crate::util::{guard_status, overlaps, slice_from_raw};
use dstu_core::key_line::{decode, encode, KeyKind, KeyLineError};
use std::ffi::CStr;
use std::os::raw::c_char;

/// A buffer of this size holds any key line, and any raw key read from one. A file longer than this
/// is no key file.
pub const DSTU_KEY_LINE_MAX_BYTES: usize = 256;
const _: () = assert!(DSTU_KEY_LINE_MAX_BYTES == dstu_core::key_line::MAX_LINE_BYTES);

fn key_line_status(e: KeyLineError) -> DstuStatus {
    match e {
        KeyLineError::WrongKeyLength(_) => DstuStatus::DSTU_ERR_INVALID_LENGTH,
        KeyLineError::NotKeyLine | KeyLineError::Malformed(_) | KeyLineError::CheckMismatch(_) => {
            DstuStatus::DSTU_ERR_BAD_KEY_LINE
        }
        KeyLineError::WrongKind { .. } => DstuStatus::DSTU_ERR_WRONG_KEY_KIND,
    }
}

/// The checks both functions share, then `convert`, whose result goes to `out`.
///
/// # Safety
///
/// As for [`dstu_key_line_encode`].
unsafe fn run<T: AsRef<[u8]>>(
    kind: *const c_char,
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    convert: impl FnOnce(KeyKind, &[u8]) -> Result<T, KeyLineError>,
) -> DstuStatus {
    if overlaps(input, input_len, out.cast_const(), out_cap) {
        return DstuStatus::DSTU_ERR_INVALID_ARGUMENT;
    }
    if kind.is_null() || out.is_null() || out_len.is_null() {
        return DstuStatus::DSTU_ERR_NULL_POINTER;
    }
    let Some(input) = (unsafe { slice_from_raw(input, input_len) }) else {
        return DstuStatus::DSTU_ERR_NULL_POINTER;
    };
    let name = unsafe { CStr::from_ptr(kind) }.to_str().unwrap_or("");
    let Some(kind) = KeyKind::from_name(name) else {
        return DstuStatus::DSTU_ERR_INVALID_ARGUMENT;
    };
    let result = match convert(kind, input) {
        Ok(result) => result,
        Err(e) => return key_line_status(e),
    };
    let bytes = result.as_ref();
    if bytes.len() > out_cap {
        return DstuStatus::DSTU_ERR_BUFFER_TOO_SMALL;
    }
    unsafe {
        std::slice::from_raw_parts_mut(out, bytes.len()).copy_from_slice(bytes);
        out_len.write(bytes.len());
    }
    DstuStatus::DSTU_OK
}

/// Writes the key line for a raw key, a final `\n` included, to `out` and its length to `*out_len`.
/// No NUL is added. A key file of `uacrypt` is exactly these bytes, and a line of a secret kind is as
/// secret as the key.
///
/// `kind` is the kind's name, as `uacrypt key-import --kind` takes it: `symmetric` (a
/// `dstu_secretstream` key), or `sign163`, `sign257`, `sign431`, `box256`, `box384`, `box512` followed
/// by `-secret` or `-public`. The key's length is checked against the kind; the key itself is not, and
/// a key of another kind with the same length cannot be noticed.
///
/// Returns `DSTU_OK`, `DSTU_ERR_INVALID_ARGUMENT` (an unknown `kind`, or overlapping buffers),
/// `DSTU_ERR_INVALID_LENGTH` (not this kind's key length), `DSTU_ERR_BUFFER_TOO_SMALL`
/// (`DSTU_KEY_LINE_MAX_BYTES` is always enough), or `DSTU_ERR_NULL_POINTER`. Nothing is written on
/// failure.
///
/// # Safety
///
/// `kind` must be NULL or a valid NUL-terminated string; `key` valid for reads of `key_len` bytes
/// when non-null and `key_len > 0`; `out` NULL or valid for writes of `out_cap` bytes; `out_len` NULL
/// or valid for a write.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_key_line_encode(
    kind: *const c_char,
    key: *const u8,
    key_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> DstuStatus {
    guard_status(|| unsafe { run(kind, key, key_len, out, out_cap, out_len, encode) })
}

/// Reads a key line that must hold a key of kind `expected_kind` (see `dstu_key_line_encode`), writes
/// the raw key to `out` and its length to `*out_len`. The line may end with `\n`, `\r\n` or nothing.
///
/// Returns `DSTU_OK`, `DSTU_ERR_BAD_KEY_LINE` (not a key line, or a damaged one),
/// `DSTU_ERR_WRONG_KEY_KIND` (a valid line of another kind), or, as `dstu_key_line_encode`,
/// `DSTU_ERR_INVALID_ARGUMENT`, `DSTU_ERR_BUFFER_TOO_SMALL` and `DSTU_ERR_NULL_POINTER`. Nothing is
/// written on failure. The key is not validated: that is the key constructor's job.
///
/// # Safety
///
/// As for `dstu_key_line_encode`, with `line` in place of `key`.
#[must_use]
#[no_mangle]
pub unsafe extern "C" fn dstu_key_line_decode(
    expected_kind: *const c_char,
    line: *const u8,
    line_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> DstuStatus {
    guard_status(|| unsafe { run(expected_kind, line, line_len, out, out_cap, out_len, decode) })
}
