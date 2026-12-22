//! T-348: the key-line C ABI, called as the .NET/Go/C++ bindings call it, on the shared vectors.

use dstu_core_capi::key_line::*;
use dstu_core_capi::DstuStatus;
use std::ffi::CString;
use std::os::raw::c_char;
use std::ptr;

const VECTORS: &str = include_str!("../../dstu-core/tests/vectors/key-line/lines.json");

type Call =
    unsafe extern "C" fn(*const c_char, *const u8, usize, *mut u8, usize, *mut usize) -> DstuStatus;

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let pattern = format!("\"{key}\": \"");
    let start = line.find(&pattern).unwrap() + pattern.len();
    &line[start..start + line[start..].find('"').unwrap()]
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The output, or the status and proof that nothing was written.
fn call(f: Call, kind: &str, input: &[u8], cap: usize) -> Result<Vec<u8>, DstuStatus> {
    let kind = CString::new(kind).unwrap();
    let mut out = [0xaa; DSTU_KEY_LINE_MAX_BYTES];
    let mut len = usize::MAX;
    let status = unsafe {
        f(
            kind.as_ptr(),
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            cap,
            &raw mut len,
        )
    };
    if status == DstuStatus::DSTU_OK {
        assert!(out[len..].iter().all(|&b| b == 0xaa));
        return Ok(out[..len].to_vec());
    }
    assert!(
        out.iter().all(|&b| b == 0xaa) && len == usize::MAX,
        "written on {status:?}"
    );
    Err(status)
}

#[test]
fn the_shared_lines_go_both_ways_and_an_exact_buffer_is_enough() {
    let mut seen = 0;
    for v in VECTORS.lines().filter(|l| l.contains("\"key_hex\"")) {
        let (kind, key) = (field(v, "kind"), unhex(field(v, "key_hex")));
        let line = format!("{}\n", field(v, "line")).into_bytes();
        assert_eq!(
            call(dstu_key_line_encode, kind, &key, line.len()),
            Ok(line.clone())
        );
        assert_eq!(
            call(dstu_key_line_decode, kind, &line, key.len()),
            Ok(key.clone())
        );
        let small = Err(DstuStatus::DSTU_ERR_BUFFER_TOO_SMALL);
        assert_eq!(
            call(dstu_key_line_encode, kind, &key, line.len() - 1),
            small
        );
        assert_eq!(
            call(dstu_key_line_decode, kind, &line, key.len() - 1),
            small
        );
        seen += 1;
    }
    assert_eq!(seen, 13);
}

#[test]
fn every_shared_rejection_has_its_status() {
    let mut seen = 0;
    for v in VECTORS.lines().filter(|l| l.contains("\"line_hex\"")) {
        let wanted = match field(v, "error") {
            "wrong_kind" => DstuStatus::DSTU_ERR_WRONG_KEY_KIND,
            _ => DstuStatus::DSTU_ERR_BAD_KEY_LINE,
        };
        let line = unhex(field(v, "line_hex"));
        let got = call(dstu_key_line_decode, field(v, "expected"), &line, 256);
        assert_eq!(got, Err(wanted), "{}", field(v, "name"));
        seen += 1;
    }
    assert_eq!(seen, 30);
}

#[test]
fn misuse_is_refused_with_its_own_status() {
    for kind in ["", "box", "BOX256-SECRET", "box256-secret ", "sign257"] {
        for f in [dstu_key_line_encode as Call, dstu_key_line_decode] {
            let got = call(f, kind, &[0; 32], 256);
            assert_eq!(got, Err(DstuStatus::DSTU_ERR_INVALID_ARGUMENT), "{kind:?}");
        }
    }
    for len in [0, 31, 33] {
        let got = call(dstu_key_line_encode, "symmetric", &vec![0; len], 256);
        assert_eq!(got, Err(DstuStatus::DSTU_ERR_INVALID_LENGTH));
    }
    let not_utf8 = [0xffu8, 0];
    let key = [0u8; 32];
    let mut out = [0u8; 256];
    let mut n = 0usize;
    let kind = c"symmetric".as_ptr();
    let (o, l) = (out.as_mut_ptr(), &raw mut n);
    let null = DstuStatus::DSTU_ERR_NULL_POINTER;
    let bad = DstuStatus::DSTU_ERR_INVALID_ARGUMENT;
    for f in [dstu_key_line_encode as Call, dstu_key_line_decode] {
        unsafe {
            assert_eq!(f(ptr::null(), key.as_ptr(), 32, o, 256, l), null);
            assert_eq!(f(kind, ptr::null(), 32, o, 256, l), null);
            assert_eq!(f(kind, key.as_ptr(), 32, ptr::null_mut(), 256, l), null);
            assert_eq!(f(kind, key.as_ptr(), 32, o, 256, ptr::null_mut()), null);
            assert_eq!(
                f(not_utf8.as_ptr().cast(), key.as_ptr(), 32, o, 256, l),
                bad
            );
            assert_eq!(
                f(kind, o.cast_const().add(200), 32, o, 256, l),
                bad,
                "overlap"
            );
        }
    }
    assert_eq!((out, n), ([0; 256], 0));
}
