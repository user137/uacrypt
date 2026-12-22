//! The text form of a key: one line that says what the key is (`docs/CLI.md` "Key files", D-212,
//! D-285). `uacrypt` writes its key files in it, so a program and `uacrypt` can use the same file.
//!
//! ```text
//! <prefix>:<key in lower-case hex>:<8 hex digits of check>
//! ```
//!
//! The prefix names the [`KeyKind`], so a key of another kind is refused before it is used: raw keys
//! of different kinds often have the same length. The check is the first 4 bytes of a Kupyna-256 hash
//! over the prefix and the key. It catches a typing error, not an attack.
//!
//! [`encode`] and [`decode`] do not look at the key itself: pass the result to the key type's own
//! constructor, which refuses an invalid one. Raw bytes carry no kind, so [`encode`] can't notice a
//! wrong one of the same length either.
//!
//! No branch and no table lookup in the hex conversion depends on key digits; the check goes through
//! Kupyna, whose S-box lookups do (D-19). The buffers made here are wiped on
//! drop; a returned value can leave a copy on the stack (D-281).
//!
//! ```rust
//! use dstu_core::key_line::{decode, encode, KeyKind};
//!
//! let line = encode(KeyKind::Symmetric, &[0x42; 32]).expect("a symmetric key is 32 bytes");
//! assert!(line.as_bytes().starts_with(b"UACRYPT-SECRET-SYMMETRIC:4242"));
//!
//! let key = decode(KeyKind::Symmetric, line.as_bytes()).expect("the line was just made");
//! assert_eq!(key.as_bytes(), [0x42; 32]);
//! assert!(decode(KeyKind::Box256Secret, line.as_bytes()).is_err());
//! ```

use crate::hazmat::kupyna::Kupyna256Hasher;
use core::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Domain separation for the check value; the `-v1` is the format version.
const CHECK_DOMAIN: &[u8] = b"uacrypt-key-v1";
const CHECK_BYTES: usize = 4;
const MAX_KEY_BYTES: usize = 108;

/// No valid line is longer, its line end included: a reader can refuse a bigger file unread.
pub const MAX_LINE_BYTES: usize = 256;

/// What a key line holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// A [`crate::crypto_secretstream`] key (`uacrypt encrypt`).
    Symmetric,
    /// A [`crate::crypto_sign`] signing key.
    Sign163Secret,
    /// A [`crate::crypto_sign`] verifying key.
    Sign163Public,
    /// A [`crate::crypto_sign257`] signing key.
    Sign257Secret,
    /// A [`crate::crypto_sign257`] verifying key.
    Sign257Public,
    /// A [`crate::crypto_sign431`] signing key.
    Sign431Secret,
    /// A [`crate::crypto_sign431`] verifying key.
    Sign431Public,
    /// A `crypto_box` secret key.
    Box256Secret,
    /// A `crypto_box` public key.
    Box256Public,
    /// A `crypto_box384` secret key.
    Box384Secret,
    /// A `crypto_box384` public key.
    Box384Public,
    /// A `crypto_box512` secret key.
    Box512Secret,
    /// A `crypto_box512` public key.
    Box512Public,
}

impl KeyKind {
    /// Every kind.
    pub const ALL: [KeyKind; 13] = [
        KeyKind::Symmetric,
        KeyKind::Sign163Secret,
        KeyKind::Sign163Public,
        KeyKind::Sign257Secret,
        KeyKind::Sign257Public,
        KeyKind::Sign431Secret,
        KeyKind::Sign431Public,
        KeyKind::Box256Secret,
        KeyKind::Box256Public,
        KeyKind::Box384Secret,
        KeyKind::Box384Public,
        KeyKind::Box512Secret,
        KeyKind::Box512Public,
    ];

    /// The first field of the line. Secret kinds are upper case, like age's `AGE-SECRET-KEY-`, so a
    /// secret key is hard to mistake for something to share.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            KeyKind::Symmetric => "UACRYPT-SECRET-SYMMETRIC",
            KeyKind::Sign163Secret => "UACRYPT-SECRET-SIGN163",
            KeyKind::Sign163Public => "uacrypt-sign163-public",
            KeyKind::Sign257Secret => "UACRYPT-SECRET-SIGN257",
            KeyKind::Sign257Public => "uacrypt-sign257-public",
            KeyKind::Sign431Secret => "UACRYPT-SECRET-SIGN431",
            KeyKind::Sign431Public => "uacrypt-sign431-public",
            KeyKind::Box256Secret => "UACRYPT-SECRET-BOX256",
            KeyKind::Box256Public => "uacrypt-box256-public",
            KeyKind::Box384Secret => "UACRYPT-SECRET-BOX384",
            KeyKind::Box384Public => "uacrypt-box384-public",
            KeyKind::Box512Secret => "UACRYPT-SECRET-BOX512",
            KeyKind::Box512Public => "uacrypt-box512-public",
        }
    }

    /// Length of the raw key.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            KeyKind::Sign163Secret => 21,
            KeyKind::Symmetric | KeyKind::Box256Secret | KeyKind::Box256Public => 32,
            KeyKind::Sign257Secret => 33,
            KeyKind::Sign163Public => 42,
            KeyKind::Box384Secret | KeyKind::Box384Public => 48,
            KeyKind::Sign431Secret => 54,
            KeyKind::Box512Secret | KeyKind::Box512Public => 64,
            KeyKind::Sign257Public => 66,
            KeyKind::Sign431Public => MAX_KEY_BYTES,
        }
    }

    /// Whether the key must stay secret.
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(
            self,
            KeyKind::Symmetric
                | KeyKind::Sign163Secret
                | KeyKind::Sign257Secret
                | KeyKind::Sign431Secret
                | KeyKind::Box256Secret
                | KeyKind::Box384Secret
                | KeyKind::Box512Secret
        )
    }

    /// The kind's name, e.g. `box384-public`: `uacrypt key-import --kind`, the C ABI and the language
    /// bindings use the same one.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            KeyKind::Symmetric => "symmetric",
            KeyKind::Sign163Secret => "sign163-secret",
            KeyKind::Sign163Public => "sign163-public",
            KeyKind::Sign257Secret => "sign257-secret",
            KeyKind::Sign257Public => "sign257-public",
            KeyKind::Sign431Secret => "sign431-secret",
            KeyKind::Sign431Public => "sign431-public",
            KeyKind::Box256Secret => "box256-secret",
            KeyKind::Box256Public => "box256-public",
            KeyKind::Box384Secret => "box384-secret",
            KeyKind::Box384Public => "box384-public",
            KeyKind::Box512Secret => "box512-secret",
            KeyKind::Box512Public => "box512-public",
        }
    }

    /// The kind with this [`Self::name`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<KeyKind> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// The kind of a line that starts with `<prefix>:`, whether or not the rest is valid.
    #[must_use]
    pub fn of_line(line: &[u8]) -> Option<KeyKind> {
        Self::ALL.into_iter().find(|kind| {
            line.strip_prefix(kind.prefix().as_bytes())
                .is_some_and(|rest| rest.first() == Some(&b':'))
        })
    }
}

/// Why [`encode`] or [`decode`] refused. No variant carries key material or text from the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLineError {
    /// [`encode`]: a raw key of this kind has another length.
    WrongKeyLength(KeyKind),
    /// The input starts with no known prefix: a raw key, or another file.
    NotKeyLine,
    /// The prefix is known, but the rest is not `:<hex>:<check>` of the right length, or something
    /// follows the line.
    Malformed(KeyKind),
    /// The check does not match the key: the line was mistyped or edited.
    CheckMismatch(KeyKind),
    /// A valid line, of another kind than the caller asked for.
    WrongKind {
        /// The kind the line holds.
        found: KeyKind,
        /// The kind the caller asked for.
        expected: KeyKind,
    },
}

impl fmt::Display for KeyLineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyLineError::WrongKeyLength(kind) => {
                write!(
                    f,
                    "a {} key must be exactly {} bytes",
                    kind.name(),
                    kind.key_len()
                )
            }
            KeyLineError::NotKeyLine => f.write_str("not a key line"),
            KeyLineError::Malformed(kind) => write!(f, "malformed {} key line", kind.name()),
            KeyLineError::CheckMismatch(kind) => {
                write!(
                    f,
                    "damaged {} key line: its check does not match",
                    kind.name()
                )
            }
            KeyLineError::WrongKind { found, expected } => {
                write!(
                    f,
                    "the line holds a {} key, not a {} key",
                    found.name(),
                    expected.name()
                )
            }
        }
    }
}

impl core::error::Error for KeyLineError {}

/// A key line made by [`encode`], its final `\n` included. Wiped on drop.
pub struct KeyLine {
    bytes: Zeroizing<[u8; MAX_LINE_BYTES]>,
    len: usize,
}

impl KeyLine {
    /// The line. It holds the whole key: a line of a secret kind is as secret as the key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn push(&mut self, bytes: &[u8]) {
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn push_hex(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.push(&[hex_digit(byte >> 4), hex_digit(byte & 0x0f)]);
        }
    }
}

impl AsRef<[u8]> for KeyLine {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for KeyLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyLine(..)")
    }
}

/// The raw key [`decode`] read. Wiped on drop.
pub struct RawKey {
    bytes: Zeroizing<[u8; MAX_KEY_BYTES]>,
    kind: KeyKind,
}

impl RawKey {
    /// The key, [`KeyKind::key_len`] bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.kind.key_len()]
    }

    /// The kind the line named.
    #[must_use]
    pub fn kind(&self) -> KeyKind {
        self.kind
    }
}

impl AsRef<[u8]> for RawKey {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for RawKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawKey")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// The line for `key`, with a final `\n`.
///
/// # Errors
///
/// [`KeyLineError::WrongKeyLength`] if `key` is not [`KeyKind::key_len`] bytes.
pub fn encode(kind: KeyKind, key: &[u8]) -> Result<KeyLine, KeyLineError> {
    if key.len() != kind.key_len() {
        return Err(KeyLineError::WrongKeyLength(kind));
    }
    let mut line = KeyLine {
        bytes: Zeroizing::new([0; MAX_LINE_BYTES]),
        len: 0,
    };
    line.push(kind.prefix().as_bytes());
    line.push(b":");
    line.push_hex(key);
    line.push(b":");
    line.push_hex(&check_value(kind, key));
    line.push(b"\n");
    Ok(line)
}

/// Reads a line that must hold a key of the `expected` kind. One final `\n` or `\r\n` is allowed.
///
/// # Errors
///
/// Every [`KeyLineError`] except [`KeyLineError::WrongKeyLength`]. A damaged line of another kind is
/// reported as damaged.
pub fn decode(expected: KeyKind, line: &[u8]) -> Result<RawKey, KeyLineError> {
    let key = decode_any(line)?;
    if key.kind != expected {
        return Err(KeyLineError::WrongKind {
            found: key.kind,
            expected,
        });
    }
    Ok(key)
}

/// Reads a line of any kind, for a caller that accepts several: check [`RawKey::kind`].
///
/// # Errors
///
/// [`KeyLineError::NotKeyLine`], [`KeyLineError::Malformed`] or [`KeyLineError::CheckMismatch`].
pub fn decode_any(line: &[u8]) -> Result<RawKey, KeyLineError> {
    let line = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line);
    let kind = KeyKind::of_line(line).ok_or(KeyLineError::NotKeyLine)?;
    let fields = &line[kind.prefix().len() + 1..];
    let hex_len = 2 * kind.key_len();
    if fields.len() != hex_len + 1 + 2 * CHECK_BYTES || fields[hex_len] != b':' {
        return Err(KeyLineError::Malformed(kind));
    }
    let mut key = RawKey {
        bytes: Zeroizing::new([0; MAX_KEY_BYTES]),
        kind,
    };
    let mut check = [0u8; CHECK_BYTES];
    let valid = decode_hex(&fields[..hex_len], &mut key.bytes[..kind.key_len()])
        & decode_hex(&fields[hex_len + 1..], &mut check);
    if valid != 1 {
        return Err(KeyLineError::Malformed(kind));
    }
    if !bool::from(check_value(kind, key.as_bytes()).ct_eq(&check)) {
        return Err(KeyLineError::CheckMismatch(kind));
    }
    Ok(key)
}

fn check_value(kind: KeyKind, key: &[u8]) -> [u8; CHECK_BYTES] {
    let mut hasher = Kupyna256Hasher::new();
    hasher.update(CHECK_DOMAIN);
    hasher.update(&[0]);
    hasher.update(kind.prefix().as_bytes());
    hasher.update(&[0]);
    hasher.update(key);
    let digest = hasher.finalize();
    let mut check = [0u8; CHECK_BYTES];
    check.copy_from_slice(&digest[..CHECK_BYTES]);
    check
}

/// Lower-case hex digit of `n` (0..=15) without a branch or a table lookup.
fn hex_digit(n: u8) -> u8 {
    let n = i32::from(n);
    let letter_gap = ((9 - n) >> 31) & i32::from(b'a' - b'0' - 10);
    // `n` is 0..=15, so the sum is at most b'f'.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let digit = (n + i32::from(b'0') + letter_gap) as u8;
    digit
}

/// Value of lower-case hex digit `c` and 1 if `c` is one, else (0, 0); no branch, no table.
fn hex_value(c: u8) -> (u8, u8) {
    let c = i32::from(c);
    let d = c - i32::from(b'0');
    let l = c - i32::from(b'a') + 10;
    let d_ok = !((d | (9 - d)) >> 31) & 1;
    let l_ok = !(((l - 10) | (15 - l)) >> 31) & 1;
    let value = (d & -d_ok) | (l & -l_ok);
    // Both are 0..=15 and 0..=1 by construction.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let out = (value as u8, (d_ok | l_ok) as u8);
    out
}

/// Decodes `hex` into `out` (`hex.len() == 2 * out.len()`); returns 1 if every digit was valid.
fn decode_hex(hex: &[u8], out: &mut [u8]) -> u8 {
    let mut ok = 1u8;
    for (byte, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
        let (hi, hi_ok) = hex_value(pair[0]);
        let (lo, lo_ok) = hex_value(pair[1]);
        *byte = (hi << 4) | lo;
        ok &= hi_ok & lo_ok;
    }
    ok
}

/// Two `:`, both hex fields and a CR LF: [`encode`]'s buffer holds every kind.
const _: () = {
    const MAX_PREFIX_BYTES: usize = 24;
    let mut i = 0;
    while i < KeyKind::ALL.len() {
        let kind = KeyKind::ALL[i];
        assert!(kind.prefix().len() <= MAX_PREFIX_BYTES && kind.key_len() <= MAX_KEY_BYTES);
        i += 1;
    }
    assert!(MAX_PREFIX_BYTES + 2 * (MAX_KEY_BYTES + CHECK_BYTES) + 4 <= MAX_LINE_BYTES);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_digit_and_value_cover_every_nibble_and_byte() {
        for n in 0..16u8 {
            assert_eq!(hex_digit(n), b"0123456789abcdef"[usize::from(n)]);
        }
        for c in 0..=255u8 {
            let expected = match c {
                b'0'..=b'9' => (c - b'0', 1),
                b'a'..=b'f' => (c - b'a' + 10, 1),
                _ => (0, 0),
            };
            assert_eq!(hex_value(c), expected, "byte {c:#04x}");
        }
    }
}
