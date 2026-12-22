//! `dstu_core::key_line` (T-348, D-285) against the shared vectors every binding also reads:
//! 13 lines computed outside the code, and edits of them that must be refused.

use dstu_core::key_line::{decode, decode_any, encode, KeyKind, KeyLineError, MAX_LINE_BYTES};

const VECTORS: &str = include_str!("vectors/key-line/lines.json");

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let pattern = format!("\"{key}\": \"");
    let start = line.find(&pattern).expect(key) + pattern.len();
    let end = start + line[start..].find('"').expect("closing quote");
    &line[start..end]
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

struct Golden {
    kind: KeyKind,
    secret: bool,
    key: Vec<u8>,
    line: &'static str,
}

fn golden() -> Vec<Golden> {
    let lines: Vec<Golden> = VECTORS
        .lines()
        .filter(|l| l.contains("\"key_hex\""))
        .map(|l| Golden {
            kind: KeyKind::from_name(field(l, "kind")).expect("a known kind"),
            secret: l.contains("\"secret\": true"),
            key: unhex(field(l, "key_hex")),
            line: field(l, "line"),
        })
        .collect();
    assert_eq!(lines.len(), KeyKind::ALL.len());
    lines
}

#[test]
fn encode_gives_the_shared_lines() {
    for g in golden() {
        let line = encode(g.kind, &g.key).expect("the vector key has the right length");
        assert_eq!(line.as_bytes(), format!("{}\n", g.line).as_bytes());
        assert_eq!(g.kind.key_len(), g.key.len(), "{:?}", g.kind);
        assert_eq!(g.kind.is_secret(), g.secret, "{:?}", g.kind);
        assert!(line.as_bytes().len() < MAX_LINE_BYTES, "room for a CR");
    }
}

#[test]
fn decode_reads_the_shared_lines_with_lf_crlf_or_no_line_end() {
    for g in golden() {
        for end in ["", "\n", "\r\n"] {
            let text = format!("{}{end}", g.line);
            let key = decode(g.kind, text.as_bytes()).expect("a shared line");
            assert_eq!((key.kind(), key.as_bytes()), (g.kind, g.key.as_slice()));
        }
    }
}

#[test]
fn decode_refuses_every_shared_rejection_with_its_reason() {
    let mut seen = 0;
    for case in VECTORS.lines().filter(|l| l.contains("\"line_hex\"")) {
        let name = field(case, "name");
        let expected = KeyKind::from_name(field(case, "expected")).expect("a known kind");
        let line = unhex(field(case, "line_hex"));
        let error = decode(expected, &line).expect_err(name);
        let wanted = match field(case, "error") {
            "not_key_line" => KeyLineError::NotKeyLine,
            "malformed" => KeyLineError::Malformed(expected),
            "check_mismatch" => KeyLineError::CheckMismatch(expected),
            "wrong_kind" => KeyLineError::WrongKind {
                found: decode_any(&line).expect("a valid line").kind(),
                expected,
            },
            other => panic!("unknown reason {other}"),
        };
        assert_eq!(error, wanted, "{name}");
        seen += 1;
    }
    assert_eq!(seen, 30);
}

/// Every one of a line's bytes is covered: by the prefix, the separators or the check.
#[test]
fn any_changed_byte_is_refused() {
    for g in golden() {
        // One hash per byte: Miri takes a sample.
        for i in (0..g.line.len()).step_by(if cfg!(miri) { 41 } else { 1 }) {
            let mut line = g.line.as_bytes().to_vec();
            line[i] ^= 0x01;
            assert!(decode_any(&line).is_err(), "{:?}, byte {i}", g.kind);
        }
    }
}

#[test]
fn a_key_of_another_length_is_not_encoded() {
    for kind in KeyKind::ALL {
        for len in [0, kind.key_len() - 1, kind.key_len() + 1, 4096] {
            assert_eq!(
                encode(kind, &vec![0; len]).expect_err("another length"),
                KeyLineError::WrongKeyLength(kind)
            );
        }
    }
}

#[test]
fn names_and_prefixes_are_distinct_and_only_the_exact_name_is_known() {
    for (i, a) in KeyKind::ALL.iter().enumerate() {
        assert_eq!(KeyKind::from_name(a.name()), Some(*a));
        assert_eq!(KeyKind::from_name(&a.name().to_uppercase()), None);
        assert_eq!(a.is_secret(), a.prefix().starts_with("UACRYPT-SECRET-"));
        for b in &KeyKind::ALL[i + 1..] {
            assert_ne!(a.prefix(), b.prefix());
            assert_ne!(a.name(), b.name());
        }
    }
    assert_eq!(KeyKind::from_name(""), None);
}

/// Errors, and the `Debug` form of both results, show no part of the key.
#[test]
fn nothing_printed_holds_the_key() {
    let key = [0x9a; 32];
    let line = encode(KeyKind::Symmetric, &key).expect("32 bytes");
    let raw = decode(KeyKind::Symmetric, line.as_bytes()).expect("own line");
    let mut damaged = line.as_bytes().to_vec();
    damaged[30] = b'8';
    let mut printed = format!("{line:?} {raw:?}");
    for (kind, text) in [
        (KeyKind::Symmetric, damaged.as_slice()),
        (KeyKind::Symmetric, &damaged[..40]),
        (KeyKind::Symmetric, &damaged[25..]),
        (KeyKind::Box256Secret, line.as_bytes()),
    ] {
        let error = decode(kind, text).expect_err("refused");
        printed += &format!("{error} {error:?}");
    }
    // The key as hex and as a list of bytes, then the line's text as a list of bytes.
    for shown in ["9a9a", "154, 154", "57, 97, 57"] {
        assert!(!printed.contains(shown), "{printed}");
    }
}
