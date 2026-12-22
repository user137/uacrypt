#![no_main]
//! `key_line::decode_any` on any bytes: no panic, and a line it accepts is exactly the line
//! `encode` writes for that key, but for the line end (T-348).

use dstu_core::key_line::{decode_any, encode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = decode_any(data) {
        let line = encode(key.kind(), key.as_bytes()).expect("a decoded key has its kind's length");
        let body = line
            .as_bytes()
            .strip_suffix(b"\n")
            .expect("encode ends the line");
        let rest = data.strip_prefix(body).expect("one form per key");
        assert!(matches!(rest, b"" | b"\n" | b"\r\n"));
    }
});
