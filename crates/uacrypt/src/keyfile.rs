//! Typed key files (`docs/TASKS.md` T-256, `docs/DECISIONS.md` D-212): every key `uacrypt` writes
//! is one text line that says what it is, so a key of the wrong kind is rejected by name before any
//! work (rule R1) instead of failing later, or worse, not failing at all (`box-seal` accepted a box
//! secret key as a public key and wrote a file nobody could open). The format itself is
//! [`dstu_core::key_line`] (T-348); here are the files and the words of the error messages.

use crate::CliError;
use dstu_core::key_line::{self, decode_any, KeyKind, KeyLineError, MAX_LINE_BYTES};
use std::path::Path;
use zeroize::Zeroizing;

/// How error messages name the kind.
pub(crate) fn label(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::Symmetric => "symmetric key (for encrypt/decrypt)",
        KeyKind::Sign163Secret => "signing key (DSTU 4145, m=163)",
        KeyKind::Sign163Public => "verifying key (DSTU 4145, m=163)",
        KeyKind::Sign257Secret => "signing key (DSTU 4145, m=257)",
        KeyKind::Sign257Public => "verifying key (DSTU 4145, m=257)",
        KeyKind::Sign431Secret => "signing key (DSTU 4145, m=431)",
        KeyKind::Sign431Public => "verifying key (DSTU 4145, m=431)",
        KeyKind::Box256Secret => "box secret key (DSTU 9041, l(p)=256)",
        KeyKind::Box256Public => "box public key (DSTU 9041, l(p)=256)",
        KeyKind::Box384Secret => "box secret key (DSTU 9041, l(p)=384)",
        KeyKind::Box384Public => "box public key (DSTU 9041, l(p)=384)",
        KeyKind::Box512Secret => "box secret key (DSTU 9041, l(p)=512)",
        KeyKind::Box512Public => "box public key (DSTU 9041, l(p)=512)",
    }
}

/// The command that produces a key of this kind.
pub(crate) fn made_by(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::Symmetric => "uacrypt keygen",
        KeyKind::Sign163Secret => "uacrypt sign-keygen163",
        KeyKind::Sign257Secret => "uacrypt sign-keygen",
        KeyKind::Sign431Secret => "uacrypt sign-keygen431",
        KeyKind::Sign163Public | KeyKind::Sign257Public | KeyKind::Sign431Public => {
            "uacrypt sign-pubkey"
        }
        KeyKind::Box256Secret => "uacrypt box-keygen256",
        KeyKind::Box384Secret => "uacrypt box-keygen",
        KeyKind::Box512Secret => "uacrypt box-keygen512",
        KeyKind::Box256Public | KeyKind::Box384Public | KeyKind::Box512Public => {
            "uacrypt box-pubkey"
        }
    }
}

/// The "what to do instead" sentence of a wrong-kind error.
/// Both curves' public kinds are made by the same command, so makers are deduplicated.
pub(crate) fn wrong_kind_hint(expected: &[KeyKind]) -> String {
    let mut makers: Vec<String> = Vec::new();
    for maker in expected.iter().map(|k| format!("`{}`", made_by(*k))) {
        if !makers.contains(&maker) {
            makers.push(maker);
        }
    }
    format!("make the right key with {}", makers.join(" or "))
}

/// The key line for `key`.
///
/// # Panics
///
/// If `key` is not `kind.key_len()` bytes. Every caller passes a library type's own encoding or a
/// length-checked raw file, so that is a bug here, and no key file must come out of it.
pub(crate) fn encode(kind: KeyKind, key: &[u8]) -> Zeroizing<Vec<u8>> {
    match key_line::encode(kind, key) {
        Ok(line) => Zeroizing::new(line.as_bytes().to_vec()),
        Err(e) => unreachable!("every caller passes a key of its kind's own length: {e}"),
    }
}

/// The check value of `key` as 8 hex digits, for `key-import`'s report line. Public data: it is
/// already part of every key file.
pub(crate) fn check_hex(kind: KeyKind, key: &[u8]) -> String {
    let line = encode(kind, key);
    let end = line.len() - 1;
    String::from_utf8_lossy(&line[end - 8..end]).into_owned()
}

/// Bytes [`sniff_kind`] needs: a UTF-8 BOM, the longest prefix and its `:`.
pub(crate) const SNIFF_LEN: usize = 28;

/// The kind of a file starting with `<prefix>:` - the start of a key line, even a damaged one or
/// one an editor re-saved with a UTF-8 BOM. Looks at no key hex, so a caller only ever reads
/// [`SNIFF_LEN`] bytes of a secret key file.
pub(crate) fn sniff_kind(head: &[u8]) -> Option<KeyKind> {
    KeyKind::of_line(head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head))
}

/// Reads `--key` for `command`, accepting only the `expected` kinds.
///
/// # Errors
///
/// [`CliError::Io`] if the file can't be read, [`CliError::KeyFileNotTyped`],
/// [`CliError::KeyFileMalformed`], [`CliError::KeyCheckMismatch`], or
/// [`CliError::KeyKindMismatch`] naming what was found and what `command` needs.
pub(crate) fn read_key(
    path: &Path,
    command: &'static str,
    expected: &'static [KeyKind],
) -> Result<(KeyKind, Zeroizing<Vec<u8>>), CliError> {
    use std::io::Read;
    let io_err = |e: std::io::Error| CliError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    };
    // T-302: sized up front so `read_to_end` never reallocates, which would leave un-wiped copies
    // of the key hex behind (as `passphrase.rs` does for the same reason).
    let mut text = Zeroizing::new(Vec::with_capacity(MAX_LINE_BYTES + 1));
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_LINE_BYTES as u64 + 1).read_to_end(&mut text))
        .map_err(io_err)?;
    let key = decode_any(&text).map_err(|e| {
        let path = path.to_path_buf();
        match e {
            KeyLineError::Malformed(kind) => CliError::KeyFileMalformed { path, kind },
            KeyLineError::CheckMismatch(kind) => CliError::KeyCheckMismatch { path, kind },
            // `decode_any` returns neither of the last two.
            KeyLineError::NotKeyLine
            | KeyLineError::WrongKeyLength(_)
            | KeyLineError::WrongKind { .. } => CliError::KeyFileNotTyped(path),
        }
    })?;
    if !expected.contains(&key.kind()) {
        return Err(CliError::KeyKindMismatch {
            path: path.to_path_buf(),
            command,
            found: key.kind(),
            expected,
        });
    }
    Ok((key.kind(), Zeroizing::new(key.as_bytes().to_vec())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_kind_matches_only_prefix_colon_at_offset_zero() {
        for kind in KeyKind::ALL {
            let prefix = kind.prefix().as_bytes();
            assert!(prefix.len() < SNIFF_LEN, "{kind:?}");
            let mut head = prefix.to_vec();
            head.push(b':');
            assert_eq!(sniff_kind(&head), Some(kind));
            head.extend_from_slice(b"not hex at all");
            assert_eq!(sniff_kind(&head), Some(kind));
            assert_eq!(sniff_kind(prefix), None, "{kind:?}: no colon");
            assert_eq!(sniff_kind(&prefix[..prefix.len() - 1]), None);
            let mut shifted = b" ".to_vec();
            shifted.extend_from_slice(&head);
            assert_eq!(sniff_kind(&shifted), None);
            let mut bom = b"\xef\xbb\xbf".to_vec();
            bom.extend_from_slice(&head);
            assert_eq!(sniff_kind(&bom), Some(kind), "{kind:?}: an editor's BOM");
            bom.splice(0..0, *b"\xef\xbb\xbf");
            assert_eq!(sniff_kind(&bom), None, "{kind:?}: only one BOM");
            let swapped: Vec<u8> = head
                .iter()
                .map(|b| {
                    if b.is_ascii_uppercase() {
                        b.to_ascii_lowercase()
                    } else {
                        b.to_ascii_uppercase()
                    }
                })
                .collect();
            assert_eq!(sniff_kind(&swapped), None, "{kind:?}: case swapped");
        }
        assert_eq!(
            KeyKind::ALL.iter().map(|k| 3 + k.prefix().len() + 1).max(),
            Some(SNIFF_LEN)
        );
        assert_eq!(sniff_kind(b""), None);
    }

    #[test]
    fn hint_names_each_making_command_once() {
        assert_eq!(
            wrong_kind_hint(&[KeyKind::Box256Public, KeyKind::Box512Public]),
            "make the right key with `uacrypt box-pubkey`"
        );
        assert_eq!(
            wrong_kind_hint(&[KeyKind::Sign257Secret, KeyKind::Sign163Secret]),
            "make the right key with `uacrypt sign-keygen` or `uacrypt sign-keygen163`"
        );
        assert_eq!(
            wrong_kind_hint(&[KeyKind::Sign257Public, KeyKind::Sign163Public]),
            "make the right key with `uacrypt sign-pubkey`"
        );
        assert_eq!(
            wrong_kind_hint(&[KeyKind::Symmetric]),
            "make the right key with `uacrypt keygen`"
        );
        // D-279: the unsuffixed box-keygen makes an l(p)=384 key since 0.10.0.
        assert_eq!(
            wrong_kind_hint(&[
                KeyKind::Box256Secret,
                KeyKind::Box384Secret,
                KeyKind::Box512Secret
            ]),
            "make the right key with `uacrypt box-keygen256` or `uacrypt box-keygen` or `uacrypt box-keygen512`"
        );
    }
}
